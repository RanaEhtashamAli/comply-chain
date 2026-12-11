"""
Guards two defects that a green test suite cannot see, because both are about
what happens *outside* the test environment.

1. A third-party module imported at runtime but declared only under the dev or
   test extras. The suite passes because the dev environment has it; the
   shipped image does not, and the feature returns an error to every caller.
   This is how MFA reached production dead.

2. `Path(os.environ.get(VAR, ''))` is `Path('.')`, which is truthy, so an `or`
   fallback after it never fires. State then lands in the process's working
   directory instead of the intended home, and moves when the working directory
   does. This is how the audit chain lost its entries.
"""

import ast
import os
import pathlib

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGE = REPO_ROOT / "complychain"

# Distribution name -> module name, where they differ.
_MODULE_ALIASES = {
    "scikit-learn": "sklearn",
    "pyyaml": "yaml",
    "python-multipart": "multipart",
    "liboqs-python": "oqs",
    "uvicorn[standard]": "uvicorn",
}

# Imported behind try/except with a working fallback, so absence degrades
# rather than breaks. nacl only accelerates memory zeroing; ctypes.memset
# does the same job when it is missing.
_OPTIONAL_WITH_FALLBACK = {"nacl"}

# Present because a dependency pulls them in, not declared directly.
_TRANSITIVE = {"starlette", "pydantic"}


def _image_extras() -> list:
    """
    The extras Dockerfile.api actually installs, read from the Dockerfile so
    this test tracks the deployed image rather than a copy of it that can
    drift.
    """
    import re

    dockerfile = (REPO_ROOT / "Dockerfile.api").read_text()
    m = re.search(r"pip install[^\n]*?'\.\[([a-z,\s]+)\]'", dockerfile)
    assert m, "could not find the extras Dockerfile.api installs"
    return [part.strip() for part in m.group(1).split(",") if part.strip()]


_IMAGE_EXTRAS = _image_extras()


def _declared_modules() -> set:
    """
    Modules installed by the shipped image: core dependencies plus the extras
    Dockerfile.api asks for. Parsed as TOML rather than by regex, because a
    non-greedy `\\[(.*?)\\]` terminates on the bracket inside
    "uvicorn[standard]" and silently truncates the list it is checking.
    """
    import re

    # tomllib entered the stdlib in 3.11; this project's floor is 3.9, so fall
    # back to the tomli backport it was derived from. Declared under [dev].
    try:
        import tomllib
    except ModuleNotFoundError:  # Python < 3.11
        import tomli as tomllib

    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
    project = data["project"]
    extras = project.get("optional-dependencies", {})

    requirements = list(project["dependencies"])
    for extra in _IMAGE_EXTRAS:
        assert extra in extras, f"pyproject has no '{extra}' extra"
        requirements += extras[extra]

    modules = set()
    for req in requirements:
        name = req.split(";")[0].strip()
        name = re.split(r"[<>=!~\s(]", name, maxsplit=1)[0].strip().lower()
        if not name:
            continue
        modules.add(_MODULE_ALIASES.get(name, name.replace("-", "_")))
    return modules


def _runtime_imports() -> dict:
    import sys

    if not hasattr(sys, "stdlib_module_names"):
        # 3.10+ only. The invariant this guards is a property of the source
        # tree, not of the interpreter, so the 3.12 leg enforces it for every
        # leg; approximating the stdlib list by hand would just add a second
        # thing to keep correct.
        pytest.skip("sys.stdlib_module_names requires Python 3.10+")
    stdlib = set(sys.stdlib_module_names)
    found: dict = {}
    for path in PACKAGE.rglob("*.py"):
        if "tests" in path.parts:
            continue
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module.split(".")[0]]
            for name in names:
                if name in stdlib or name == "complychain":
                    continue
                found.setdefault(name, set()).add(str(path.relative_to(REPO_ROOT)))
    return found


def test_every_runtime_import_ships_in_the_image():
    declared = _declared_modules()
    undeclared = {
        name: sorted(files)
        for name, files in _runtime_imports().items()
        if name not in declared
        and name not in _OPTIONAL_WITH_FALLBACK
        and name not in _TRANSITIVE
    }
    assert not undeclared, (
        "imported at runtime but not installed by the shipped image "
        f"(add to pyproject dependencies or an extra the image installs): {undeclared}"
    )


def test_pyotp_is_a_runtime_dependency_of_the_api():
    """
    Named explicitly: MFA is one of the GLBA controls the compliance check
    scores, so without pyotp that control cannot pass on any deployment.
    """
    assert "pyotp" in _declared_modules()


@pytest.mark.parametrize(
    "module_path, env_var, expected_tail",
    [
        ("complychain/audit_system.py", "COMPLYCHAIN_AUDIT_DIR", "audit"),
        ("complychain/compliance/mfa.py", "COMPLYCHAIN_MFA_DIR", "mfa"),
        ("complychain/compliance/training.py", "COMPLYCHAIN_TRAINING_DIR", "training"),
        (
            "complychain/compliance/change_management.py",
            "COMPLYCHAIN_CHANGE_LOG_DIR",
            "changes",
        ),
        (
            "complychain/compliance/vendor_management.py",
            "COMPLYCHAIN_VENDOR_DIR",
            "vendors",
        ),
    ],
)
def test_unset_state_dir_falls_back_to_home_not_cwd(
    module_path, env_var, expected_tail
):
    """The `or Path(...)` form silently resolves to the working directory."""
    source = (REPO_ROOT / module_path).read_text()
    assert ") or Path.home()" not in source, (
        f"{module_path} uses `Path(os.environ.get({env_var}, '')) or ...`, which is "
        "Path('.') and always truthy — the fallback never fires and state lands "
        "in the working directory"
    )
    assert env_var in source
    assert expected_tail in source


def test_managers_default_under_home_when_the_env_var_is_empty(monkeypatch, tmp_path):
    """The behavioural half: an empty variable must not mean 'here'."""
    monkeypatch.setenv("HOME", str(tmp_path))

    from complychain.compliance.change_management import ChangeManager
    from complychain.compliance.training import TrainingManager

    for var in ("COMPLYCHAIN_CHANGE_LOG_DIR", "COMPLYCHAIN_TRAINING_DIR"):
        monkeypatch.setenv(var, "")

    home = pathlib.Path(os.path.expanduser("~"))
    assert ChangeManager()._log_dir == home / ".complychain" / "changes"
    assert TrainingManager()._store_dir == home / ".complychain" / "training"
