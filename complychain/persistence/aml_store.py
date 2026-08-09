"""
Durable backing for the AML transaction graph.

AMLGraph (complychain/detection/graph.py) keeps everything in memory: an
nx.DiGraph plus a list of edges, with no file or database anywhere. That is fine
for a library call, but an accumulating graph behind a REST API that forgets
everything on restart is worse than useless — it would report "no patterns
detected" with total confidence, having silently lost the transactions that
formed them.

So edges are appended to a JSONL file on the mounted volume and replayed into a
fresh graph at startup. This mirrors how monitoring jobs already survive a
restart (api/routes/monitor.py persists to jobs.json and rehydrates via
MonitoringScheduler.restore_job).

JSONL rather than a single JSON document: appending one line per transaction is
O(1) and a truncated final line costs one edge rather than the whole history.
"""

import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

DEFAULT_AML_DIR = "/audit_chain/aml"
_FILENAME = "aml_edges.jsonl"


def aml_dir() -> Path:
    return Path(os.environ.get("COMPLYCHAIN_AML_DIR", DEFAULT_AML_DIR))


def _store_file() -> Path:
    return aml_dir() / _FILENAME


def append_edge(tx_data: Dict[str, Any], tx_id: str) -> None:
    """Record one transaction. Best-effort: never fail the caller's request."""
    try:
        directory = aml_dir()
        directory.mkdir(parents=True, exist_ok=True)
        row = {
            "tx_id": tx_id,
            "originator": str(tx_data.get("originator", "unknown")),
            "beneficiary": str(tx_data.get("beneficiary", "unknown")),
            "amount": float(tx_data.get("amount", 0) or 0),
            "timestamp": float(tx_data.get("timestamp", time.time()) or time.time()),
        }
        with open(_store_file(), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    except Exception as exc:
        logger.warning("Could not persist AML edge: %s", exc)


def load_edges(window_seconds: Optional[int] = None) -> List[Dict[str, Any]]:
    """
    Replay persisted edges, optionally dropping anything older than the window.

    A malformed line is skipped rather than aborting the replay: one corrupt
    edge should not cost the entire graph.
    """
    path = _store_file()
    if not path.exists():
        return []

    cutoff = (time.time() - window_seconds) if window_seconds else None
    rows: List[Dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if cutoff is not None and float(row.get("timestamp", 0)) < cutoff:
                    continue
                rows.append(row)
    except Exception as exc:
        logger.warning("Could not read AML edge store: %s", exc)
        return []
    return rows


def rewrite(rows: List[Dict[str, Any]]) -> None:
    """
    Replace the store with `rows`, atomically.

    Used when the graph is pruned or reset, so the file cannot grow without
    bound and does not resurrect pruned edges on the next restart. Writes to a
    temporary file and renames, so an interrupted prune leaves the previous
    history intact rather than a half-written one.
    """
    try:
        directory = aml_dir()
        directory.mkdir(parents=True, exist_ok=True)
        tmp = _store_file().with_suffix(".jsonl.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")
        os.replace(tmp, _store_file())
    except Exception as exc:
        logger.warning("Could not rewrite AML edge store: %s", exc)
