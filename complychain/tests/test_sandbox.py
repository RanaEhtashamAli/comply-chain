"""
Security tests for the managed-path sandbox.

These guard an irreversible operation: everything that reaches
DataDisposal.dispose() over HTTP passes through resolve_managed_path() first,
and dispose() overwrites and unlinks whatever it is handed. A gap here is not a
bug that produces a wrong answer, it is a bug that destroys data.
"""

import os
from pathlib import Path

import pytest

from complychain.compliance.sandbox import (
    SandboxViolation,
    managed_root,
    relative_to_root,
    resolve_managed_path,
)


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = tmp_path / "managed"
    r.mkdir()
    monkeypatch.setenv("COMPLYCHAIN_MANAGED_DATA_DIR", str(r))
    return r.resolve()


def test_root_is_created_if_absent(tmp_path, monkeypatch):
    target = tmp_path / "not-yet-there"
    monkeypatch.setenv("COMPLYCHAIN_MANAGED_DATA_DIR", str(target))
    assert managed_root().exists()


def test_plain_subpath_resolves(root):
    (root / "report.txt").write_text("data")
    assert resolve_managed_path("report.txt") == root / "report.txt"


def test_nested_subpath_resolves(root):
    (root / "a" / "b").mkdir(parents=True)
    (root / "a" / "b" / "c.txt").write_text("data")
    assert resolve_managed_path("a/b/c.txt") == root / "a" / "b" / "c.txt"


def test_empty_subpath_is_the_root(root):
    for value in ("", None, ".", "/"):
        assert resolve_managed_path(value) == root


# --- escape attempts --------------------------------------------------------

def test_parent_traversal_is_refused(root):
    with pytest.raises(SandboxViolation):
        resolve_managed_path("../../etc/passwd")


def test_deep_parent_traversal_is_refused(root):
    with pytest.raises(SandboxViolation):
        resolve_managed_path("a/../../../../../../etc/passwd")


def test_absolute_path_is_treated_as_relative_not_honoured(root):
    """An absolute path is a caller error; it must not reach the real /etc."""
    (root / "etc").mkdir()
    (root / "etc" / "passwd").write_text("inside the sandbox")
    resolved = resolve_managed_path("/etc/passwd")
    assert resolved == root / "etc" / "passwd"
    assert resolved.read_text() == "inside the sandbox"


def test_absolute_path_outside_root_is_refused_when_absent(root):
    with pytest.raises(SandboxViolation):
        resolve_managed_path("/etc/shadow")


def test_symlink_leaf_pointing_outside_is_refused(root, tmp_path):
    outside = tmp_path / "secret.txt"
    outside.write_text("do not shred me")
    (root / "link.txt").symlink_to(outside)

    with pytest.raises(SandboxViolation):
        resolve_managed_path("link.txt")

    assert outside.exists(), "the symlink target must be left untouched"


def test_symlinked_parent_directory_is_refused(root, tmp_path):
    outside_dir = tmp_path / "elsewhere"
    outside_dir.mkdir()
    (outside_dir / "secret.txt").write_text("do not shred me")
    (root / "linkdir").symlink_to(outside_dir, target_is_directory=True)

    with pytest.raises(SandboxViolation):
        resolve_managed_path("linkdir/secret.txt")

    assert (outside_dir / "secret.txt").exists()


def test_symlink_pointing_inside_root_is_still_refused(root):
    """
    A link that currently points inside is still refused: its target can be
    swapped between this check and the unlink that follows.
    """
    (root / "real.txt").write_text("data")
    (root / "alias.txt").symlink_to(root / "real.txt")
    with pytest.raises(SandboxViolation):
        resolve_managed_path("alias.txt")


def test_missing_path_is_refused_when_must_exist(root):
    with pytest.raises(SandboxViolation):
        resolve_managed_path("nope.txt")


def test_missing_path_allowed_when_must_exist_false(root):
    assert resolve_managed_path("nope.txt", must_exist=False) == root / "nope.txt"


def test_violation_message_does_not_leak_the_absolute_path(root):
    with pytest.raises(SandboxViolation) as exc:
        resolve_managed_path("../../etc/passwd")
    assert str(root) not in str(exc.value)
    assert "/etc/passwd" not in str(exc.value)


def test_relative_to_root_renders_relative(root):
    (root / "x").mkdir()
    (root / "x" / "y.txt").write_text("d")
    assert relative_to_root(root / "x" / "y.txt") == os.path.join("x", "y.txt")
