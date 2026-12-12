import io
import json
import logging
import os
import shutil
import tempfile
import threading
import uuid
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable, Optional

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

logger = logging.getLogger(__name__)

# Import GLBA requirements with fallback
try:
    from complychain.compliance.glba_engine import GLBA_REQUIREMENTS
except ImportError:
    GLBA_REQUIREMENTS = {
        "risk_assessment": {
            "section": "§314.4(b)",
            "title": "Risk Assessment",
            "implemented": True,
        },
        "access_controls": {
            "section": "§314.4(c)(1)",
            "title": "Access Controls",
            "implemented": True,
        },
        "data_inventory": {
            "section": "§314.4(c)(2)",
            "title": "Data Inventory and Classification",
            "implemented": False,
        },
        "data_encryption": {
            "section": "§314.4(c)(3)",
            "title": "Data Encryption at Rest and in Transit",
            "implemented": True,
        },
        "secure_development": {
            "section": "§314.4(c)(4)",
            "title": "Secure Development Practices",
            "implemented": True,
        },
        "multi_factor_auth": {
            "section": "§314.4(c)(5)",
            "title": "Multi-Factor Authentication",
            "implemented": False,
        },
        "data_disposal": {
            "section": "§314.4(c)(6)",
            "title": "Customer Information Disposal",
            "implemented": False,
        },
        "change_management": {
            "section": "§314.4(c)(7)",
            "title": "Change Management Procedures",
            "implemented": False,
        },
        "audit_monitoring": {
            "section": "§314.4(c)(8)",
            "title": "Audit Trails and Activity Monitoring",
            "implemented": True,
        },
        "testing_monitoring": {
            "section": "§314.4(d)",
            "title": "Testing and Monitoring",
            "implemented": True,
        },
        "employee_training": {
            "section": "§314.4(e)",
            "title": "Employee Security Training",
            "implemented": False,
        },
        "vendor_management": {
            "section": "§314.4(f)",
            "title": "Vendor Management and Oversight",
            "implemented": False,
        },
        "incident_response": {
            "section": "§314.4(h)",
            "title": "Incident Response Plan",
            "implemented": True,
        },
    }


def read_chain(audit_dir: Path) -> dict:
    """Read an audit chain from disk, preferring the append-only JSONL log.

    Entries are written one JSON object per line to audit_chain.jsonl, and the
    full audit_chain.json snapshot is only refreshed on demand. Anything that
    reads the chain without going through GLBAAuditor must come through here,
    or it will see a stale snapshot.

    Returns the legacy snapshot shape -- {'chain_hash', 'merkle_root',
    'entries'} with hex-encoded signatures -- so existing callers are
    unaffected. Returns zero entries when neither file exists.
    """
    audit_dir = Path(audit_dir)
    jsonl_file = audit_dir / "audit_chain.jsonl"
    snapshot_file = audit_dir / "audit_chain.json"

    if jsonl_file.exists():
        entries = []
        with jsonl_file.open("r") as handle:
            for line_no, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    logger.warning(
                        f"Skipping unreadable audit entry at "
                        f"{jsonl_file}:{line_no} (truncated write?)"
                    )
        return {
            "chain_hash": entries[-1]["hash"] if entries else "0" * 64,
            "merkle_root": entries[-1]["merkle_root"] if entries else "",
            "entries": entries,
        }

    if snapshot_file.exists():
        loaded = json.loads(snapshot_file.read_text())
        # json.loads returns Any, and the declared return type says dict. A
        # snapshot file holding a list or a string would have been handed
        # back as if it were the chain state.
        if isinstance(loaded, dict):
            return loaded
        logger.warning(
            "Ignoring %s: expected a JSON object, found %s",
            snapshot_file,
            type(loaded).__name__,
        )

    return {"chain_hash": "0" * 64, "merkle_root": "", "entries": []}


def chain_exists(audit_dir: Path) -> bool:
    """True when an audit chain is present in either storage format."""
    audit_dir = Path(audit_dir)
    return (audit_dir / "audit_chain.jsonl").exists() or (
        audit_dir / "audit_chain.json"
    ).exists()


class SimpleMerkleTree:
    """Merkle tree with incremental root maintenance, for audit chain integrity.

    Appending keeps a cached node per level and recomputes only the rightmost
    path, which is O(log n) per append instead of the O(n) full rebuild this
    used to do. With the rebuild, logging n transactions cost O(n^2): 1,600
    appends took 0.78s, and loading a 50,000-entry chain replayed every leaf.

    The root values are unchanged. Odd levels still duplicate their last node
    (the Bitcoin convention), so a given leaf sequence produces exactly the
    root the old implementation produced -- which matters because every entry
    already written to disk stores its root, and the verifier recomputes and
    compares them.

    Why only the rightmost path changes: level L+1 node j is
    H(L[2j] + L[2j+1]), with the last one H(L[k-1] + L[k-1]) when L has an odd
    count k. Appending to L either adds a new final parent (k was even) or
    rewrites the final parent that had been a self-pair (k was odd). Either
    way nothing before index (k-1)//2 moves.
    """

    def __init__(self, hashfunc: Callable[..., Any] = sha256) -> None:
        self.hashfunc = hashfunc
        self.leaves: list[bytes] = []
        # _levels[0] holds leaf digests; each higher level holds its parents.
        self._levels: list[list[bytes]] = []
        self.merkle_root = hashfunc(b"empty").hexdigest()

    def append(self, data: bytes) -> None:
        self.leaves.append(data)

        if not self._levels:
            self._levels = [[]]
        self._levels[0].append(self.hashfunc(data).digest())

        level = 0
        while True:
            current = self._levels[level]
            if len(current) == 1:
                self.merkle_root = current[0].hex()
                return

            if len(self._levels) <= level + 1:
                self._levels.append([])
            parent = self._levels[level + 1]

            count = len(current)
            index = (count - 1) // 2
            left = current[2 * index]
            # A missing right child means an odd count: pair the node with
            # itself, as the full-rebuild version did.
            right = current[2 * index + 1] if 2 * index + 1 < count else left
            node = self.hashfunc(left + right).digest()

            if len(parent) == index:
                parent.append(node)
            else:
                parent[index] = node
            # Nothing may survive past the node just written.
            del parent[index + 1 :]

            level += 1


class GLBAAuditor:
    """
    GLBA §314.4(c)(8) — Audit Trails and Activity Monitoring.

    Provides a Merkle-chained audit log with optional disk persistence.
    The chain_dir parameter sets where the audit JSON file is stored.
    Default: ~/.complychain/audit/ (overridable via COMPLYCHAIN_AUDIT_DIR).
    """

    def __init__(self, chain_dir: Optional[Path] = None) -> None:
        self._lock = threading.Lock()
        self.audit_log: list[dict[str, Any]] = []
        self.merkle_tree = SimpleMerkleTree(hashfunc=sha256)
        self.chain_hash = "0" * 64  # Genesis hash

        # Resolve persistence directory.
        # NB: `Path(os.environ.get(..., ''))` is Path('.') — which is truthy —
        # so an `or` fallback here never fired and the chain was written to the
        # process's working directory, while AuditChainVerifier and
        # GET /audit/chain both read ~/.complychain/audit. Writer and reader
        # disagreed, so entries appeared to vanish. Resolve it explicitly.
        _env_dir = os.environ.get("COMPLYCHAIN_AUDIT_DIR", "").strip()
        default_dir = (
            Path(_env_dir) if _env_dir else Path.home() / ".complychain" / "audit"
        )
        self.chain_dir = Path(chain_dir) if chain_dir else default_dir
        self.chain_file = self.chain_dir / "audit_chain.json"
        # Append-only write path. The snapshot above is rewritten in full and
        # so cannot be touched per transaction; see flush_legacy_chain.
        self.chain_jsonl = self.chain_dir / "audit_chain.jsonl"

        self._load_chain()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    @staticmethod
    def _restore_signature(entry: dict) -> dict:
        """Turn a hex-encoded signature back into bytes, in place."""
        if isinstance(entry.get("sig"), str):
            try:
                entry["sig"] = bytes.fromhex(entry["sig"])
            except ValueError:
                entry["sig"] = entry["sig"].encode()
        return entry

    def _adopt_entry(self, entry: dict) -> None:
        """Add a loaded entry to the in-memory log and Merkle tree."""
        self.audit_log.append(entry)
        self.merkle_tree.append(json.dumps(entry["tx"], sort_keys=True).encode())

    def _load_chain(self) -> None:
        """Load an existing audit chain, preferring the append-only log."""
        if self.chain_jsonl.exists():
            self._load_from_jsonl()
        elif self.chain_file.exists():
            self._load_from_legacy_snapshot()

    def _load_from_jsonl(self) -> None:
        try:
            with self.chain_jsonl.open("r") as handle:
                for line_no, line in enumerate(handle, start=1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        # A crash mid-append leaves a half-written final line.
                        # Everything before it is intact, so keep it rather
                        # than discarding the whole chain.
                        logger.warning(
                            f"Skipping unreadable audit entry at "
                            f"{self.chain_jsonl}:{line_no} (truncated write?)"
                        )
                        continue
                    self._adopt_entry(self._restore_signature(entry))
            if self.audit_log:
                self.chain_hash = self.audit_log[-1]["hash"]
            logger.info(
                f"Loaded audit chain: {len(self.audit_log)} entries from {self.chain_jsonl}"
            )
        except Exception as e:
            logger.warning(f"Could not load audit chain from {self.chain_jsonl}: {e}")

    def _load_from_legacy_snapshot(self) -> None:
        """Read a pre-3.2 audit_chain.json and migrate it to the JSONL log."""
        try:
            data = json.loads(self.chain_file.read_text())
            self.chain_hash = data.get("chain_hash", "0" * 64)
            for entry in data.get("entries", []):
                self._adopt_entry(self._restore_signature(entry))
            logger.info(
                f"Loaded audit chain: {len(self.audit_log)} entries from {self.chain_file}"
            )
            if self.audit_log:
                self._rewrite_jsonl()
        except Exception as e:
            logger.warning(f"Could not load audit chain from {self.chain_file}: {e}")

    def _serializable(self, entry: dict) -> dict:
        """Entry with its signature hex-encoded, ready for JSON."""
        return {
            **{k: v for k, v in entry.items() if k != "sig"},
            "sig": (
                entry["sig"].hex() if isinstance(entry["sig"], bytes) else entry["sig"]
            ),
        }

    def _append_jsonl(self, entry: dict) -> None:
        """Append one entry. O(1) in the size of the chain."""
        try:
            self.chain_dir.mkdir(parents=True, exist_ok=True)
            existed = self.chain_jsonl.exists()
            with self.chain_jsonl.open("a") as handle:
                handle.write(json.dumps(self._serializable(entry), default=str) + "\n")
            if not existed:
                os.chmod(self.chain_jsonl, 0o600)
        except Exception as e:
            logger.error(f"Failed to append audit entry: {e}")

    def _rewrite_jsonl(self) -> None:
        """Write the whole in-memory log to the JSONL file (migration only)."""
        try:
            self.chain_dir.mkdir(parents=True, exist_ok=True)
            with self.chain_jsonl.open("w") as handle:
                for entry in self.audit_log:
                    handle.write(
                        json.dumps(self._serializable(entry), default=str) + "\n"
                    )
            os.chmod(self.chain_jsonl, 0o600)
        except Exception as e:
            logger.error(f"Failed to migrate audit chain to {self.chain_jsonl}: {e}")

    def flush_legacy_chain(self) -> None:
        """Write the full audit_chain.json snapshot.

        This serializes every entry, so it is O(n) and must not be called per
        transaction -- doing exactly that is what made logging O(n^2). Call it
        when something is about to read the snapshot: report generation, or an
        integrity check via AuditChainVerifier.
        """
        self._save_chain()

    def _save_chain(self) -> None:
        """Atomically persist audit chain to disk."""
        try:
            self.chain_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "chain_hash": self.chain_hash,
                "merkle_root": self.merkle_tree.merkle_root,
                "entries": [
                    {
                        **{k: v for k, v in e.items() if k != "sig"},
                        "sig": (
                            e["sig"].hex() if isinstance(e["sig"], bytes) else e["sig"]
                        ),
                    }
                    for e in self.audit_log
                ],
            }
            with tempfile.NamedTemporaryFile(
                mode="w", dir=self.chain_dir, delete=False, suffix=".tmp"
            ) as f:
                json.dump(payload, f, indent=2, default=str)
                tmp_path = f.name
            shutil.move(tmp_path, self.chain_file)
            # Restrict file permissions: owner read/write only
            os.chmod(self.chain_file, 0o600)
        except Exception as e:
            logger.error(f"Failed to persist audit chain: {e}")

    # ------------------------------------------------------------------
    # Core audit operations
    # ------------------------------------------------------------------

    def log_transaction(self, tx_data: dict, signature: bytes) -> str:
        """
        Append a transaction to the Merkle-chained audit log (§314.4(c)(8)).
        Returns the audit entry ID.  Thread-safe.
        """
        with self._lock:
            tx_bytes = json.dumps(tx_data, sort_keys=True).encode()
            self.merkle_tree.append(tx_bytes)

            audit_id = str(uuid.uuid4())
            sig_hex = signature.hex() if isinstance(signature, bytes) else signature
            new_hash = sha256(
                f"{self.chain_hash}{self.merkle_tree.merkle_root}{sig_hex}".encode()
            ).hexdigest()

            entry = {
                "id": audit_id,
                "tx": tx_data,
                "sig": signature,
                "prev_hash": self.chain_hash,
                "merkle_root": self.merkle_tree.merkle_root,
                "hash": new_hash,
                "timestamp": datetime.now().isoformat(),
            }
            self.audit_log.append(entry)
            self.chain_hash = new_hash

        # Append one line instead of rewriting every entry. The old code
        # re-serialized the whole log per transaction, so at 1,500 entries it
        # was rewriting 679 KB each time and 1,500 inserts cost 14s.
        self._append_jsonl(entry)
        return audit_id

    def calculate_merkle_root(self) -> str:
        return str(self.merkle_tree.merkle_root)

    def calculate_coverage(self) -> int:
        """Return the percentage of GLBA controls marked as implemented."""
        total = len(GLBA_REQUIREMENTS)
        if total == 0:
            return 100
        implemented = sum(
            1 for v in GLBA_REQUIREMENTS.values() if v.get("implemented", False)
        )
        return int((implemented / total) * 100)

    # ------------------------------------------------------------------
    # Report generation (§314.4(c)(8) / §314.4(h))
    # ------------------------------------------------------------------

    def generate_report(self, report_type: str) -> bytes:
        """
        Generate a GLBA compliance PDF report.

        report_type: 'daily' | 'monthly' | 'incident'
        """
        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=letter)
        width, height = letter

        titles = {
            "daily": "GLBA Daily Report",
            "monthly": "GLBA Monthly Report",
            "incident": "GLBA Incident Report",
        }
        title_text = titles.get(report_type, f"GLBA {report_type.title()} Report")

        # Title
        c.setFont("Helvetica-Bold", 16)
        c.drawString(50, height - 50, title_text)

        if report_type == "daily":
            c.setFont("Helvetica-Bold", 14)
            c.drawString(50, height - 80, "GLBA Daily Compliance Report")

        # Regulatory citations
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, height - 120, "Regulatory Citations:")
        c.setFont("Helvetica", 10)
        c.drawString(
            50, height - 140, "• 16 CFR §314 — FTC Safeguards Rule (amended 2023)"
        )
        c.drawString(50, height - 155, "• GLBA Title V — Privacy Rule")
        c.drawString(50, height - 170, "• NIST Cybersecurity Framework")
        c.drawString(
            50, height - 185, "• NIST FIPS 204 — ML-DSA (Dilithium3 signatures)"
        )

        # Compliance matrix
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, height - 220, "GLBA §314.4 Compliance Matrix:")

        y_pos = height - 245
        c.setFont("Helvetica", 9)
        for _control_id, control_info in GLBA_REQUIREMENTS.items():
            status = (
                "Implemented" if control_info.get("implemented", False) else "Pending"
            )
            line = f"{control_info['section']}  —  {control_info['title']}  —  {status}"
            c.drawString(50, y_pos, line)
            y_pos -= 14
            if y_pos < 100:
                c.showPage()
                y_pos = height - 50

        # Summary
        coverage = self.calculate_coverage()
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, y_pos - 20, "Audit Summary:")
        c.setFont("Helvetica", 10)
        c.drawString(
            50, y_pos - 40, f"Total Transactions Logged: {len(self.audit_log)}"
        )
        c.drawString(
            50, y_pos - 55, f"Merkle Root: {self.merkle_tree.merkle_root[:32]}..."
        )
        c.drawString(50, y_pos - 70, f"Chain Hash: {self.chain_hash[:32]}...")
        c.drawString(50, y_pos - 85, f"Controls Implemented: {coverage}%")
        c.drawString(50, y_pos - 100, f"Report Generated: {datetime.now().isoformat()}")

        c.save()
        buf.seek(0)
        return buf.read()
