"""
AuditChainVerifier — walks every entry in audit_chain.json and verifies
that each entry's prev_hash matches SHA-256 of the prior serialized entry,
exactly mirroring the formula in GLBAAuditor.log_transaction().
"""

import json
import os
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Optional

from complychain.audit_system import SimpleMerkleTree, chain_exists, read_chain


@dataclass
class AuditVerificationResult:
    ok: bool
    total_entries: int
    tampered_entries: list[int] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    # Entries whose stored merkle_root or hash does not match what the
    # transaction payloads actually produce. tampered_entries covers only the
    # prev_hash linkage, which an editor who rewrites the file keeps intact.
    content_tampered: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "total_entries": self.total_entries,
            "tampered_entries": self.tampered_entries,
            "content_tampered": self.content_tampered,
            "findings": self.findings,
        }


def _compute_chain_hash(prev_hash: str, merkle_root: str, sig_hex: str) -> str:
    """Shared hash formula — must match GLBAAuditor.log_transaction() exactly."""
    return sha256(f"{prev_hash}{merkle_root}{sig_hex}".encode()).hexdigest()


class AuditChainVerifier:
    """Verifies the integrity of the GLBAAuditor Merkle-chained audit log."""

    GENESIS_HASH = "0" * 64

    def __init__(self, audit_dir: Optional[Path] = None) -> None:
        self._audit_dir = audit_dir or Path(
            os.environ.get(
                "COMPLYCHAIN_AUDIT_DIR", str(Path.home() / ".complychain" / "audit")
            )
        )

    def verify(self) -> AuditVerificationResult:
        if not chain_exists(self._audit_dir):
            return AuditVerificationResult(
                ok=False,
                total_entries=0,
                findings=["audit_chain.json not found."],
            )

        try:
            data = read_chain(self._audit_dir)
        except json.JSONDecodeError as exc:
            return AuditVerificationResult(
                ok=False,
                total_entries=0,
                findings=[f"audit_chain.json is malformed: {exc}"],
            )

        entries = data.get("entries", [])
        if not entries:
            return AuditVerificationResult(ok=True, total_entries=0)

        tampered: list[int] = []
        content_tampered: list[int] = []
        prev_hash = self.GENESIS_HASH

        # Recompute the Merkle root from the transaction payloads as we go.
        # Reading merkle_root out of the entry being audited -- which is what
        # this did -- means an edited tx is checked against a root derived
        # from that same edited tx, so nothing can ever disagree.
        tree = SimpleMerkleTree(hashfunc=sha256)

        for idx, entry in enumerate(entries):
            stored_prev = entry.get("prev_hash", "")
            if stored_prev != prev_hash:
                tampered.append(idx)

            tree.append(json.dumps(entry.get("tx"), sort_keys=True).encode())

            sig = entry.get("sig", "")
            sig_hex = sig if isinstance(sig, str) else sig.hex()
            stored_root = entry.get("merkle_root", "")
            stored_hash = entry.get("hash", "")

            # The chain hash commits to the Merkle root, which commits to every
            # transaction so far. Recomputing both is what makes an edited
            # payload visible -- including in the final entry, which no later
            # prev_hash covers.
            expected_hash = _compute_chain_hash(stored_prev, tree.merkle_root, sig_hex)
            if stored_root != tree.merkle_root or stored_hash != expected_hash:
                content_tampered.append(idx)

            # Follow the stored hash so a single edit does not cascade into a
            # mismatch on every later entry.
            prev_hash = stored_hash or expected_hash

        findings = [
            f"Entry #{i} has broken prev_hash link — possible tampering."
            for i in tampered
        ]
        findings += [
            f"Entry #{i} content does not match its recorded hash — "
            f"the transaction payload has been altered."
            for i in content_tampered
        ]
        return AuditVerificationResult(
            ok=not (tampered or content_tampered),
            total_entries=len(entries),
            tampered_entries=tampered,
            findings=findings,
            content_tampered=content_tampered,
        )
