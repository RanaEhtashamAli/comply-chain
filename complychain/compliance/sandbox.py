"""
Path sandbox for the file-touching compliance modules.

DataInventoryScanner.scan() reads file *contents* looking for SSNs and card
numbers, and DataDisposal.dispose() overwrites a file three times and unlinks
it. Neither restricts the path it is given: scan() checks only that the
directory exists, and dispose() checks only that the path exists — it then
opens the path, which follows symlinks, so shredding through a link destroys
the target's data.

That is acceptable for a library call made by an operator who already has shell
access. It is not acceptable behind an HTTP endpoint, where it becomes remote
arbitrary file read and remote file destruction, and one leaked API key is
enough to erase the audit evidence this product exists to protect.

Everything reachable over HTTP goes through resolve_managed_path(), which
confines callers to a single managed root.
"""

import os
from pathlib import Path
from typing import Optional

DEFAULT_MANAGED_ROOT = "/audit_chain/managed_data"


class SandboxViolation(ValueError):
    """Raised when a requested path escapes, or could escape, the managed root."""


def managed_root() -> Path:
    """The one directory the HTTP layer is allowed to read or delete inside."""
    root = Path(os.environ.get("COMPLYCHAIN_MANAGED_DATA_DIR", DEFAULT_MANAGED_ROOT))
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def resolve_managed_path(subpath: Optional[str], *, must_exist: bool = True) -> Path:
    """
    Resolve a caller-supplied subpath inside the managed root.

    `subpath` is always treated as relative to the root, even if it arrives
    absolute — an absolute path is a caller error, not an instruction.

    Raises SandboxViolation if the result would land outside the root, or if any
    component of the path is a symlink. Symlinks are refused rather than
    resolved-and-checked because a link whose target moves between the check and
    the open is a time-of-check/time-of-use race, and the operation on the other
    side of it is irreversible deletion.

    The exception message never contains the resolved absolute path; leaking
    filesystem layout to an HTTP caller is its own small disclosure.
    """
    root = managed_root()

    raw = (subpath or "").strip()
    if raw in ("", ".", "/"):
        return root if not must_exist or root.exists() else root

    # Strip any leading separator so "/etc/passwd" is read as a subpath of the
    # root rather than an absolute path.
    relative = raw.lstrip("/\\")

    # Walk the UNRESOLVED components first. resolve() follows symlinks, which
    # erases them from the path before they can be inspected — a link pointing
    # back inside the root would otherwise resolve to an ordinary file and pass
    # unnoticed. Checking each literal component catches both a symlinked leaf
    # and a symlinked parent directory.
    probe = root
    for part in Path(relative).parts:
        if part in ("..", "."):
            # Traversal is handled by the containment check below; stop walking
            # here rather than trying to reason about a path that moves upward.
            break
        probe = probe / part
        if probe.is_symlink():
            raise SandboxViolation(
                "Path contains a symbolic link. Symlinks are refused inside the "
                "managed data directory."
            )

    candidate = (root / relative).resolve()

    if candidate != root and not candidate.is_relative_to(root):
        raise SandboxViolation(
            "Path escapes the managed data directory. Only paths inside it may "
            "be scanned or disposed of."
        )

    if must_exist and not candidate.exists():
        raise SandboxViolation(
            "No such file or directory inside the managed data directory."
        )

    return candidate


def relative_to_root(path: Path) -> str:
    """Render a resolved path for display, relative to the root."""
    root = managed_root()
    try:
        rel = path.resolve().relative_to(root)
    except ValueError:
        return path.name
    return str(rel) if str(rel) != "." else ""
