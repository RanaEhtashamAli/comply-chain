"""
EvidencePackage — bundles all compliance artifacts into a signed, auditor-ready ZIP.

Contents of the generated ZIP:
  manifest.json               — SHA-256 hashes of all files + optional signature
  assessments/{id}.json       — one per regulation
  audit_chain.json            — copied from COMPLYCHAIN_AUDIT_DIR
  key_verification.json       — live KeyVerifier result
  mfa_verification.json       — live MFAVerifier result
  README.txt                  — instructions for the auditor

Usage:
    from complychain.export.evidence import EvidencePackage
    path = EvidencePackage().build(regulations=["glba", "soc2"])
    print(path)  # /tmp/complychain_evidence_20260704_120000.zip
"""

import hashlib
import json
import logging
import os
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

_AUDIT_README = """\
ComplyChain Evidence Package
=============================

This package was generated automatically by ComplyChain v3.0.0.

Contents:
  manifest.json         — SHA-256 inventory of all files; signature if keys were available.
  assessments/          — JSON compliance assessment results per regulation.
  audit_chain.json      — Merkle-chained transaction audit log.
  key_verification.json — Result of cryptographic key round-trip verification.
  mfa_verification.json — Result of MFA secret validation.

Review Instructions:
  1. Verify the SHA-256 hashes in manifest.json against the files in this package.
  2. Confirm the audit_chain.json entries are intact (run `complychain verify`).
  3. Confirm each regulation assessment in assessments/ has overall_status = COMPLIANT.
  4. If a signature is present in manifest.json, verify it with the public key in key_verification.json.

This package should be reviewed by a qualified Compliance Officer.
"""

_VERSION = "3.0.0"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvidencePackage:
    """Builds a signed ZIP containing all compliance artifacts for auditor review."""

    def build(
        self,
        regulations: Optional[list[str]] = None,
        output_path: Optional[Path] = None,
        sign: bool = True,
    ) -> Path:
        ts = datetime.now(tz=timezone.utc).strftime("%Y%m%d_%H%M%S")
        if output_path is None:
            output_path = Path(tempfile.gettempdir()) / f"complychain_evidence_{ts}.zip"

        file_contents: dict[str, bytes] = {}

        file_contents["README.txt"] = _AUDIT_README.encode("utf-8")

        assessments = self._build_assessments(regulations)
        for reg_id, report_bytes in assessments.items():
            file_contents[f"assessments/{reg_id}.json"] = report_bytes

        audit_bytes = self._read_audit_chain()
        if audit_bytes is not None:
            file_contents["audit_chain.json"] = audit_bytes

        from ..verification import KeyVerifier, MFAVerifier

        key_result = KeyVerifier().verify()
        file_contents["key_verification.json"] = json.dumps(
            key_result.to_dict(), indent=2
        ).encode("utf-8")

        mfa_result = MFAVerifier().verify()
        file_contents["mfa_verification.json"] = json.dumps(
            mfa_result.to_dict(), indent=2
        ).encode("utf-8")

        hashes: dict[str, str] = {
            name: _sha256_bytes(data) for name, data in file_contents.items()
        }

        manifest: dict[str, Any] = {
            "generated_at": datetime.now(tz=timezone.utc).isoformat(),
            "version": _VERSION,
            "sha256_hashes": hashes,
            "signature": None,
            # Explicit, so a reader never has to infer intent from a null
            # signature. Requesting a signature and silently receiving an
            # unsigned package is the failure mode this guards against — an
            # evidence bundle handed to an auditor should never look signed
            # when it is not.
            "signing_requested": bool(sign),
            "signed": False,
            "signing_error": None,
        }

        if sign:
            signature, error = self._sign_manifest(hashes)
            manifest["signature"] = signature
            manifest["signed"] = signature is not None
            manifest["signing_error"] = error
            if error:
                logger.warning(
                    "Evidence package requested signing but could not sign: %s", error
                )

        manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")
        file_contents["manifest.json"] = manifest_bytes

        with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, data in file_contents.items():
                zf.writestr(name, data)

        try:
            from ..events import Event, EventType, default_bus

            default_bus.emit(
                Event(
                    EventType.ASSESSMENT_COMPLETED,
                    {
                        "evidence_package": str(output_path),
                        "regulations": list(assessments.keys()),
                    },
                )
            )
        except Exception:
            pass

        return output_path

    def _build_assessments(self, regulations: Optional[list[str]]) -> dict[str, bytes]:
        from ..regulations import InstitutionProfile, default_registry

        results: dict[str, bytes] = {}

        profile = InstitutionProfile(name="Evidence Package Subject", jurisdiction="US")

        reg_list = regulations or [r.regulation_id for r in default_registry.list_all()]
        for reg_id in reg_list:
            reg = default_registry.get(reg_id)
            if reg is None:
                continue
            try:
                report = reg.assess(profile)
                d = report.to_dict() if hasattr(report, "to_dict") else {}
                results[reg_id] = json.dumps(d, indent=2, default=str).encode("utf-8")
            except Exception as exc:
                results[reg_id] = json.dumps({"error": str(exc)}).encode("utf-8")
        return results

    def _read_audit_chain(self) -> Optional[bytes]:
        audit_dir = Path(
            os.environ.get(
                "COMPLYCHAIN_AUDIT_DIR", str(Path.home() / ".complychain" / "audit")
            )
        )
        # Serialize from read_chain rather than copying the snapshot, which
        # lags behind the append-only log and would ship stale evidence.
        from ..audit_system import chain_exists, read_chain

        if chain_exists(audit_dir):
            return json.dumps(read_chain(audit_dir), indent=2, default=str).encode()
        return None

    def _sign_manifest(
        self, hashes: dict[str, str]
    ) -> tuple[Optional[str], Optional[str]]:
        """
        Sign the hash manifest.

        Returns (signature_hex, error_reason). Exactly one is non-None. This used
        to swallow every exception and return None, so a caller that asked for a
        signature and got an unsigned package had no way to tell whether signing
        had failed or had never been attempted.
        """
        try:
            from ..crypto_engine import QuantumSafeSigner

            payload = json.dumps(hashes, sort_keys=True).encode("utf-8")
            signer = QuantumSafeSigner()
            key_dir = Path(
                os.environ.get(
                    "COMPLYCHAIN_KEY_DIR", str(Path.home() / ".complychain" / "keys")
                )
            )
            priv_pem = next(key_dir.glob("private_key_*.pem"), None)
            pub_pem = next(key_dir.glob("public_key_*.pem"), None)
            if not (priv_pem and pub_pem):
                # ASCII only: this string is also returned as an HTTP header,
                # which is latin-1, so an em dash would be mangled to "?".
                return None, (
                    f"No institutional key pair found in {key_dir}. Generate or "
                    "import a key before exporting a signed package."
                )
            signer.import_private_key_pem(priv_pem.read_text())
            signer.import_public_key_pem(pub_pem.read_text())
            return signer.sign(payload).hex(), None
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"
