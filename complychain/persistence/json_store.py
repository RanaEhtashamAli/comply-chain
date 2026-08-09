"""
Small durable JSON documents on the mounted volume.

Several of the newer subsystems need to remember a handful of things across
restarts — registered webhook targets, saved rule sets, drift observations.
None warrants a database, but none may live only in memory either: state that
silently resets on restart is the failure that made the audit chain a cache and
would make an accumulating detector lie about what it has seen.

Everything lands under COMPLYCHAIN_STATE_DIR (the volume root), so a new
subsystem does not need a new environment variable and cannot accidentally
default to the container's ephemeral layer.
"""

import json
import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_STATE_DIR = "/audit_chain"


def state_dir() -> Path:
    return Path(os.environ.get("COMPLYCHAIN_STATE_DIR", DEFAULT_STATE_DIR))


def _path(name: str) -> Path:
    return state_dir() / name


def load(name: str, default: Any) -> Any:
    """Read a JSON document, returning `default` if absent or unreadable."""
    path = _path(name)
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text())
    except Exception as exc:
        logger.warning("Could not read %s: %s", name, exc)
        return default


def save(name: str, payload: Any) -> bool:
    """
    Write a JSON document atomically.

    Temp file plus rename, so an interrupted write leaves the previous document
    intact rather than a truncated one.
    """
    try:
        directory = state_dir()
        directory.mkdir(parents=True, exist_ok=True)
        target = _path(name)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, default=str))
        os.replace(tmp, target)
        return True
    except Exception as exc:
        logger.warning("Could not write %s: %s", name, exc)
        return False
