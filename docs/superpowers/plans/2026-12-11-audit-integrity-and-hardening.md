# Audit Integrity and Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the audit chain genuinely tamper-evident and linear-time, close two API-auth weaknesses, and stop the version/CI/docs drift.

**Architecture:** The Merkle tree gains a cached level structure so an append touches only the rightmost node per level — verified to produce bit-identical roots, so chains already on disk keep verifying. The verifier stops trusting the `merkle_root` and `hash` fields it is auditing and recomputes both from the transaction payloads. Persistence moves from "rewrite the whole JSON file per transaction" to an append-only JSONL log with a small meta file, with transparent fallback to the legacy format.

**Tech Stack:** Python 3.9+, pytest, FastAPI, GitHub Actions.

**Spec:** No separate spec document. This plan implements the nine findings of the 2026-12-11 code review, restated in [Findings](#findings) below; executors read that section as the spec.

## Findings

Each is reproduced on the current tree at `726e0f1`.

- **F1 — Tamper-evidence does not work (critical).** `audit_verifier.py:79` computes `expected_hash` and discards it; the loop then takes `prev_hash` from the entry's own `hash` field. It also reads `merkle_root` from the entry rather than recomputing it. Net effect: editing any entry's `tx` payload is undetected. Reproduced — changing an amount from `100` to `9999999` returns `ok=True`, `tampered_entries=[]`, `findings=[]`.
- **F2 — Audit append is O(n²) in CPU.** `SimpleMerkleTree._update_root()` rebuilds the whole tree on every `append()`. Measured: 200→0.019s, 400→0.063s, 800→0.198s, 1600→0.782s.
- **F3 — Audit append is O(n) in disk I/O.** `_save_chain()` re-serializes every entry and rewrites the whole file on every `log_transaction()`. Combined with F2: 1,500 transactions take 14.1s cumulative; 679 KB rewritten per transaction at that size.
- **F4 — Chain load is O(n²).** `_load_chain()` replays every leaf through `append()`. Extrapolates to ~13 minutes to open a 50,000-entry chain.
- **F5 — API key comparison is not constant-time.** `api/auth.py:20` uses `provided != required_key`.
- **F6 — API auth fails open silently.** With `COMPLYCHAIN_API_KEY` unset there is no auth on any route, including `/keys`, `/admin` and SAR generation, and nothing is logged.
- **F7 — Version drift.** `api/app.py:73` hardcodes `version="3.0.0"`; the package is 3.1.0. `complychain.__version__` does not exist.
- **F8 — Over-broad import guard.** `crypto_engine.py:37` catches `(ImportError, RuntimeError, Exception)`; the third subsumes the first two and hides genuine import-time errors.
- **F9 — Stale coverage badge.** README claims 89%; actual is 93%, and no CI recomputes it. The repository has no `.github/` directory.
- **F10 — The test suite is not hermetic.** Two tests in `test_crypto.py` pass locally only because the developer's `.venv` happens to have `liboqs-python`. In a clean environment they fail: `test_generate_keys_failure_raises_runtimeerror` raises `AttributeError: module 'complychain.crypto_engine' has no attribute 'oqs'`, and `test_load_keys_legacy_dilithium3_algorithm` asserts `None == 'ML-DSA-65'`. Verified by installing into a fresh venv: 1,025 passed, 2 failed. This would make CI red on its very first run, so Task 7 must fix it before adding the workflow.

## Global Constraints

- Python floor is `>=3.9,<4` (`pyproject.toml:45`). No syntax or stdlib newer than 3.9.
- `complychain` must keep installing with no compiled dependencies; `liboqs` stays optional with an RSA-4096 fallback.
- **Merkle roots must stay bit-identical for a given leaf sequence.** Chains already on disk store `merkle_root` per entry, and F1's fix recomputes and compares them. A root that changes value silently invalidates every existing chain.
- The legacy `audit_chain.json` format must stay readable. Existing deployments have these files.
- Run tests with `.venv/bin/python -m pytest`. The suite is 1,027 tests at 93% coverage and must stay green.
- Commit messages carry no Claude/Anthropic attribution and no `Co-Authored-By` trailer.

## Review Focus

Input classes the findings imply that no task's happy path exercises. Each has its test assigned to the task that owns the code.

- **Tampering with the last entry in the chain**, where there is no following entry whose `prev_hash` would catch the edit — covered in Task 2.
- **A chain of exactly 0 and exactly 1 entries**, where the Merkle tree has no pairs to hash and the duplicate-odd rule does not fire — covered in Task 1.
- **A truncated or partially-written JSONL line** from a crash mid-append, which must not make the whole chain unreadable — covered in Task 3.
- **A legacy `audit_chain.json` with no JSONL sidecar**, which must still load and verify rather than appearing empty — covered in Task 3.
- **An API key that is a prefix of the correct one** (`"secret"` vs `"secretlong"`), which a length-sensitive comparison would reject at a different speed than a same-length wrong key — covered in Task 4.

---

### Task 1: Incremental Merkle tree

Replace the full rebuild with a cached level structure. Validated against the current implementation: identical roots for all 500 prefix lengths tested, and 1,600 appends drop from 0.782s to 0.010s.

**Files:**
- Modify: `complychain/audit_system.py:91-116` (`SimpleMerkleTree`)
- Test: `complychain/tests/test_audit.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `SimpleMerkleTree` keeps its exact public surface — `__init__(self, hashfunc=sha256)`, `append(self, data: bytes) -> None`, attributes `.leaves: List[bytes]` and `.merkle_root: str`. Task 2 and Task 3 both rely on that surface being unchanged.

- [ ] **Step 1: Write the failing tests**

```python
import os, random
from hashlib import sha256
from complychain.audit_system import SimpleMerkleTree

def _reference_root(leaves, hashfunc=sha256):
    """The pre-existing full-rebuild algorithm, kept as the oracle."""
    if not leaves:
        return hashfunc(b"empty").hexdigest()
    hashes = [hashfunc(leaf).digest() for leaf in leaves]
    while len(hashes) > 1:
        if len(hashes) % 2 == 1:
            hashes.append(hashes[-1])
        hashes = [hashfunc(hashes[i] + hashes[i + 1]).digest()
                  for i in range(0, len(hashes), 2)]
    return hashes[0].hex()

def test_root_matches_reference_at_every_prefix_length():
    random.seed(1)
    tree, leaves = SimpleMerkleTree(), []
    for _ in range(200):
        leaf = os.urandom(random.randint(1, 60))
        leaves.append(leaf)
        tree.append(leaf)
        assert tree.merkle_root == _reference_root(leaves)

def test_empty_tree_root():
    assert SimpleMerkleTree().merkle_root == sha256(b"empty").hexdigest()

def test_single_leaf_root():
    tree = SimpleMerkleTree()
    tree.append(b"only")
    assert tree.merkle_root == _reference_root([b"only"])

def test_leaves_are_retained_in_order():
    tree = SimpleMerkleTree()
    for leaf in (b"a", b"b", b"c"):
        tree.append(leaf)
    assert tree.leaves == [b"a", b"b", b"c"]

def test_append_is_subquadratic():
    import time
    def elapsed(n):
        tree, start = SimpleMerkleTree(), time.perf_counter()
        for i in range(n):
            tree.append(f"tx{i}".encode())
        return time.perf_counter() - start
    small, large = elapsed(500), elapsed(4000)
    # 8x the leaves. Quadratic would be ~64x; linear ~8x. Allow 20x for noise.
    assert large < max(small * 20, 0.5)
```

- [ ] **Step 2: Run tests to verify the scaling test fails**

Run: `.venv/bin/python -m pytest complychain/tests/test_audit.py -k "reference or empty_tree or single_leaf or retained or subquadratic" -v --no-cov`
Expected: `test_append_is_subquadratic` FAILS; the four equivalence tests PASS (they pin current behavior).

- [ ] **Step 3: Rewrite `SimpleMerkleTree` in `complychain/audit_system.py`**

Keep `__init__`, `append` and the two attributes exactly as they are. Add a private `self._levels: List[List[bytes]]` where `_levels[0]` holds leaf digests and each higher level holds that level's parent digests. In `append`, push the new leaf digest onto `_levels[0]`, then walk upward: at each level, only the last parent node can change or be appended, so recompute index `j = (len(cur) - 1) // 2` from `cur[2j]` and `cur[2j+1]` (falling back to `cur[2j]` when the right child is missing, which reproduces the duplicate-odd rule), truncate anything after `j`, and stop when a level holds one node — that node is the root. Delete `_update_root`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest complychain/tests/test_audit.py -v --no-cov`
Expected: PASS, all tests in the file.

- [ ] **Step 5: Run the full suite to confirm no regression**

Run: `.venv/bin/python -m pytest -q`
Expected: 1027+ passed.

- [ ] **Step 6: Commit**

```bash
git add complychain/audit_system.py complychain/tests/test_audit.py
git commit -m "Make Merkle append incremental: O(log n) per entry, identical roots"
```

---

### Task 2: Make the verifier detect content tampering

The fix is confined to the verifier and needs no format change, because the `merkle_root` stored in each entry was genuinely derived from the transaction payloads — the verifier simply has to recompute it instead of trusting it.

**Files:**
- Modify: `complychain/verification/audit_verifier.py:63-90`
- Test: `complychain/tests/test_verification.py`

**Interfaces:**
- Consumes: `SimpleMerkleTree` from Task 1.
- Produces: `AuditVerificationResult` gains one field, `content_tampered: List[int] = field(default_factory=list)`, included in `to_dict()`. `ok` becomes `not (tampered_entries or content_tampered)`.

- [ ] **Step 1: Write the failing tests**

```python
import json
from pathlib import Path
from complychain.audit_system import GLBAAuditor
from complychain.verification import AuditChainVerifier

def _chain(tmp_path: Path, n: int = 3) -> Path:
    auditor = GLBAAuditor(chain_dir=tmp_path)
    for i in range(n):
        auditor.log_transaction({"amount": 100 + i, "beneficiary": f"E{i}"}, b"sig")
    return tmp_path / "audit_chain.json"

def test_clean_chain_verifies(tmp_path):
    _chain(tmp_path)
    assert AuditChainVerifier(audit_dir=tmp_path).verify().ok is True

def test_edited_transaction_amount_is_detected(tmp_path):
    chain_file = _chain(tmp_path)
    data = json.loads(chain_file.read_text())
    data["entries"][0]["tx"]["amount"] = 9999999
    chain_file.write_text(json.dumps(data))
    result = AuditChainVerifier(audit_dir=tmp_path).verify()
    assert result.ok is False
    assert 0 in result.content_tampered

def test_tampering_with_the_final_entry_is_detected(tmp_path):
    """No following entry's prev_hash covers the last one, so only a
    recomputed hash can catch this."""
    chain_file = _chain(tmp_path)
    data = json.loads(chain_file.read_text())
    last = len(data["entries"]) - 1
    data["entries"][last]["tx"]["beneficiary"] = "ATTACKER"
    chain_file.write_text(json.dumps(data))
    result = AuditChainVerifier(audit_dir=tmp_path).verify()
    assert result.ok is False
    assert last in result.content_tampered

def test_forged_merkle_root_is_detected(tmp_path):
    chain_file = _chain(tmp_path)
    data = json.loads(chain_file.read_text())
    data["entries"][1]["merkle_root"] = "0" * 64
    chain_file.write_text(json.dumps(data))
    assert AuditChainVerifier(audit_dir=tmp_path).verify().ok is False

def test_broken_prev_hash_link_still_detected(tmp_path):
    chain_file = _chain(tmp_path)
    data = json.loads(chain_file.read_text())
    data["entries"][1]["prev_hash"] = "f" * 64
    chain_file.write_text(json.dumps(data))
    result = AuditChainVerifier(audit_dir=tmp_path).verify()
    assert result.ok is False
    assert 1 in result.tampered_entries

def test_empty_chain_is_ok(tmp_path):
    (tmp_path / "audit_chain.json").write_text(json.dumps({"entries": []}))
    assert AuditChainVerifier(audit_dir=tmp_path).verify().ok is True
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest complychain/tests/test_verification.py -k "tamper or forged or clean_chain or empty_chain or final_entry" -v --no-cov`
Expected: the three content tests FAIL (`ok` is True, `content_tampered` attribute missing).

- [ ] **Step 3: Add `content_tampered` to `AuditVerificationResult`**

Add the field and include it in `to_dict()`.

- [ ] **Step 4: Rewrite the verification loop in `AuditChainVerifier.verify()`**

Build a `SimpleMerkleTree` and append `json.dumps(entry["tx"], sort_keys=True).encode()` for each entry in order — the same serialization `GLBAAuditor.log_transaction()` uses. For entry `i`, compare the tree's current root against the stored `merkle_root`, and compare `_compute_chain_hash(prev_hash, recomputed_root, sig_hex)` against the stored `hash`; a mismatch in either appends `i` to `content_tampered`. Keep the existing `prev_hash` link check feeding `tampered_entries`. Advance `prev_hash` from the entry's stored `hash` as now, so one edit does not cascade into every later index. Set `ok = not (tampered_entries or content_tampered)` and add a finding line per content-tampered index.

- [ ] **Step 5: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest complychain/tests/test_verification.py -v --no-cov`
Expected: PASS.

- [ ] **Step 6: Run the full suite**

Run: `.venv/bin/python -m pytest -q`
Expected: 1027+ passed. If an API or CLI test asserted on `AuditVerificationResult.to_dict()` keys, update that assertion — the new key is additive.

- [ ] **Step 7: Commit**

```bash
git add complychain/verification/audit_verifier.py complychain/tests/test_verification.py
git commit -m "Detect audit content tampering: recompute Merkle roots and entry hashes

The verifier computed expected_hash and discarded it, and read merkle_root
from the very entry it was auditing. Editing a transaction amount went
undetected and verify() still reported ok."
```

---

### Task 3: Append-only chain persistence

**Files:**
- Modify: `complychain/audit_system.py` (`GLBAAuditor._load_chain`, `_save_chain`, `log_transaction`)
- Test: `complychain/tests/test_audit.py`

**Interfaces:**
- Consumes: `SimpleMerkleTree` from Task 1.
- Produces: `GLBAAuditor` gains `self.chain_jsonl: Path` (`<chain_dir>/audit_chain.jsonl`) and a public `flush_legacy_chain() -> None` that writes the whole `audit_chain.json` snapshot. `log_transaction` keeps its signature `(tx_data: dict, signature: bytes) -> str`.

- [ ] **Step 1: Write the failing tests**

```python
import json, time
from pathlib import Path
from complychain.audit_system import GLBAAuditor

def test_entries_survive_a_reopen(tmp_path):
    a = GLBAAuditor(chain_dir=tmp_path)
    ids = [a.log_transaction({"amount": i}, b"sig") for i in range(5)]
    b = GLBAAuditor(chain_dir=tmp_path)
    assert len(b.audit_log) == 5
    assert [e["id"] for e in b.audit_log] == ids
    assert b.chain_hash == a.chain_hash
    assert b.merkle_tree.merkle_root == a.merkle_tree.merkle_root

def test_legacy_json_only_chain_still_loads(tmp_path):
    """A deployment upgrading from 3.1.0 has audit_chain.json and no JSONL."""
    a = GLBAAuditor(chain_dir=tmp_path)
    a.log_transaction({"amount": 1}, b"sig")
    a.flush_legacy_chain()
    (tmp_path / "audit_chain.jsonl").unlink()
    b = GLBAAuditor(chain_dir=tmp_path)
    assert len(b.audit_log) == 1
    assert b.chain_hash == a.chain_hash

def test_a_truncated_final_line_does_not_destroy_the_chain(tmp_path):
    a = GLBAAuditor(chain_dir=tmp_path)
    for i in range(4):
        a.log_transaction({"amount": i}, b"sig")
    jsonl = tmp_path / "audit_chain.jsonl"
    jsonl.write_text(jsonl.read_text() + '{"id": "half-writ')
    b = GLBAAuditor(chain_dir=tmp_path)
    assert len(b.audit_log) == 4

def test_legacy_snapshot_is_still_written_and_verifiable(tmp_path):
    from complychain.verification import AuditChainVerifier
    a = GLBAAuditor(chain_dir=tmp_path)
    for i in range(3):
        a.log_transaction({"amount": i}, b"sig")
    a.flush_legacy_chain()
    assert (tmp_path / "audit_chain.json").exists()
    assert AuditChainVerifier(audit_dir=tmp_path).verify().ok is True

def test_logging_throughput_is_not_quadratic(tmp_path):
    def elapsed(n, d):
        a, s = GLBAAuditor(chain_dir=d), time.perf_counter()
        for i in range(n):
            a.log_transaction({"amount": i}, b"sig")
        return time.perf_counter() - s
    small = elapsed(250, tmp_path / "a")
    large = elapsed(2000, tmp_path / "b")
    # 8x the entries; quadratic would be ~64x. Allow 20x for noise.
    assert large < max(small * 20, 1.0)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest complychain/tests/test_audit.py -k "reopen or legacy or truncated or throughput or snapshot" -v --no-cov`
Expected: FAIL — `flush_legacy_chain` is not defined and the throughput test exceeds its bound.

- [ ] **Step 3: Rewrite persistence in `complychain/audit_system.py`**

`log_transaction` appends one `json.dumps(entry) + "\n"` line to `self.chain_jsonl` (opened `"a"`, flushed) instead of calling `_save_chain`. `_load_chain` prefers the JSONL file: read it line by line, skip any line that fails `json.JSONDecodeError` and log a warning naming the line number, and rebuild `audit_log`, `merkle_tree` and `chain_hash` from what parsed. When the JSONL file is absent but `audit_chain.json` exists, load from the legacy snapshot as today and write the JSONL so the next start is fast. `flush_legacy_chain()` holds the body of the old `_save_chain` (atomic temp-file write plus `chmod 0o600`); apply the same `0o600` to the JSONL file on creation. Call `flush_legacy_chain()` from `generate_report()` so the snapshot the verifier and auditors read is current.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest complychain/tests/test_audit.py -v --no-cov`
Expected: PASS.

- [ ] **Step 5: Run the full suite**

Run: `.venv/bin/python -m pytest -q`
Expected: 1027+ passed. Tests or API routes that read `audit_chain.json` directly after logging now need a `flush_legacy_chain()` call; update them.

- [ ] **Step 6: Commit**

```bash
git add complychain/audit_system.py complychain/tests/test_audit.py
git commit -m "Append audit entries to a JSONL log instead of rewriting the whole file"
```

---

### Task 4: Harden API key authentication

**Files:**
- Modify: `complychain/api/auth.py`
- Modify: `complychain/api/app.py:66-86` (inside `create_app`)
- Test: `complychain/tests/test_api.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `APIKeyMiddleware` unchanged in name and construction. `create_app()` unchanged in signature.

- [ ] **Step 1: Write the failing tests**

```python
import logging
import pytest
from fastapi.testclient import TestClient
from complychain.api import create_app

HEADER = "X-ComplyChain-API-Key"

def test_correct_key_is_accepted(monkeypatch):
    monkeypatch.setenv("COMPLYCHAIN_API_KEY", "secretlong")
    client = TestClient(create_app())
    assert client.get("/health", headers={HEADER: "secretlong"}).status_code == 200

def test_wrong_key_is_rejected(monkeypatch):
    monkeypatch.setenv("COMPLYCHAIN_API_KEY", "secretlong")
    client = TestClient(create_app())
    assert client.get("/health", headers={HEADER: "wrong"}).status_code == 401

def test_a_prefix_of_the_key_is_rejected(monkeypatch):
    """compare_digest must not short-circuit on the shared prefix."""
    monkeypatch.setenv("COMPLYCHAIN_API_KEY", "secretlong")
    client = TestClient(create_app())
    assert client.get("/health", headers={HEADER: "secret"}).status_code == 401

def test_missing_key_is_rejected(monkeypatch):
    monkeypatch.setenv("COMPLYCHAIN_API_KEY", "secretlong")
    client = TestClient(create_app())
    assert client.get("/health").status_code == 401

def test_unauthenticated_startup_logs_a_warning(monkeypatch, caplog):
    monkeypatch.delenv("COMPLYCHAIN_API_KEY", raising=False)
    with caplog.at_level(logging.WARNING):
        create_app()
    assert any("COMPLYCHAIN_API_KEY" in r.message for r in caplog.records)

def test_auth_disabled_still_serves(monkeypatch):
    monkeypatch.delenv("COMPLYCHAIN_API_KEY", raising=False)
    client = TestClient(create_app())
    assert client.get("/health").status_code == 200
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest complychain/tests/test_api.py -k "prefix or startup_logs" -v --no-cov`
Expected: `test_unauthenticated_startup_logs_a_warning` FAILS (no warning emitted). The prefix test may pass by luck — `!=` is still the bug it guards.

- [ ] **Step 3: Use a constant-time comparison in `complychain/api/auth.py`**

Replace `provided != required_key` with `secrets.compare_digest`, guarding the `None` case first since `compare_digest` rejects `None`. Both operands must be `str` of ASCII or `bytes`; encode with `.encode()` to stay safe against a non-ASCII header value raising `TypeError`.

- [ ] **Step 4: Warn at startup in `create_app()` in `complychain/api/app.py`**

When `os.environ.get("COMPLYCHAIN_API_KEY")` is falsy, emit exactly one `logger.warning` naming `COMPLYCHAIN_API_KEY` and stating that every route — key management, admin and SAR generation included — is being served unauthenticated. Place it before the middleware registration.

- [ ] **Step 5: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest complychain/tests/test_api.py -v --no-cov`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add complychain/api/auth.py complychain/api/app.py complychain/tests/test_api.py
git commit -m "Compare API keys in constant time and warn when auth is disabled"
```

---

### Task 5: Single-source the version

**Files:**
- Modify: `complychain/__init__.py`
- Modify: `complychain/api/app.py:73`
- Test: `complychain/tests/test_api.py`

**Interfaces:**
- Produces: `complychain.__version__: str`.

- [ ] **Step 1: Write the failing tests**

```python
def test_package_exposes_its_version():
    import complychain
    from importlib.metadata import version
    assert complychain.__version__ == version("complychain")

def test_api_advertises_the_package_version():
    import complychain
    from complychain.api import create_app
    assert create_app().version == complychain.__version__
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest complychain/tests/test_api.py -k version -v --no-cov`
Expected: FAIL — `AttributeError: module 'complychain' has no attribute '__version__'`.

- [ ] **Step 3: Define `__version__` in `complychain/__init__.py`**

Read it with `importlib.metadata.version("complychain")`, falling back to `"0.0.0+unknown"` on `PackageNotFoundError` so an uninstalled source checkout still imports. Add `"__version__"` to `__all__` if the module defines one.

- [ ] **Step 4: Use it in `complychain/api/app.py`**

Replace the hardcoded `version="3.0.0"` with the imported `__version__`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest complychain/tests/test_api.py -k version -v --no-cov`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add complychain/__init__.py complychain/api/app.py complychain/tests/test_api.py
git commit -m "Expose __version__ and stop the API advertising a stale version"
```

---

### Task 6: Narrow the liboqs import guard

**Files:**
- Modify: `complychain/crypto_engine.py:30-42`
- Test: `complychain/tests/test_crypto.py`

- [ ] **Step 1: Write the failing test**

```python
def test_import_guard_does_not_catch_bare_exception():
    """A broad `except Exception` here hides real import-time failures."""
    import ast, inspect, complychain.crypto_engine as ce
    tree = ast.parse(inspect.getsource(ce))
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is not None:
            names = ([e.id for e in node.type.elts if isinstance(e, ast.Name)]
                     if isinstance(node.type, ast.Tuple)
                     else [node.type.id] if isinstance(node.type, ast.Name) else [])
            assert "Exception" not in names, (
                f"line {node.lineno}: catches bare Exception"
            )
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `.venv/bin/python -m pytest complychain/tests/test_crypto.py -k import_guard -v --no-cov`
Expected: FAIL naming line 37.

- [ ] **Step 3: Narrow the handler in `complychain/crypto_engine.py`**

Catch `(ImportError, OSError, AttributeError)` — the failure modes a missing or mismatched liboqs C library actually produces. Drop `Exception` and the now-redundant `RuntimeError` only if it is genuinely unreachable; if `oqs` can raise it, keep it in the tuple.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest complychain/tests/test_crypto.py -v --no-cov`
Expected: PASS.

- [ ] **Step 5: Run the full suite**

Run: `.venv/bin/python -m pytest -q`
Expected: 1027+ passed.

- [ ] **Step 6: Commit**

```bash
git add complychain/crypto_engine.py complychain/tests/test_crypto.py
git commit -m "Catch only real liboqs load failures, not bare Exception"
```

---

### Task 7: Make the suite hermetic, then add CI and an accurate badge

Fixing F10 comes first: adding the workflow before the suite is hermetic produces a red first run.

**Files:**
- Modify: `complychain/tests/test_crypto.py` (two tests)
- Create: `.github/workflows/tests.yml`
- Modify: `README.md:16` (coverage badge)

- [ ] **Step 1: Reproduce F10 in a clean environment**

```bash
python3 -m venv /tmp/civenv
/tmp/civenv/bin/pip install -q -e ".[api,mfa,monitoring,dev]" httpx
/tmp/civenv/bin/python -m pytest -q --no-cov -rf complychain/tests/test_crypto.py
```
Expected: 2 failed, 24 passed — `test_generate_keys_failure_raises_runtimeerror` and `test_load_keys_legacy_dilithium3_algorithm`.

- [ ] **Step 2: Skip both tests when liboqs is absent**

Both exercise the ML-DSA path specifically, so guard each with
`@pytest.mark.skipif(not crypto_engine.OQS_AVAILABLE, reason="requires liboqs")`,
importing `complychain.crypto_engine as crypto_engine` at module level. Do not
weaken the assertions — the RSA fallback path has its own tests.

- [ ] **Step 3: Verify the suite is green in the clean environment**

Run: `/tmp/civenv/bin/python -m pytest -q --no-cov`
Expected: 0 failed, 2 skipped. Then confirm nothing regressed where liboqs *is* present:
Run: `.venv/bin/python -m pytest -q`
Expected: 1027+ passed, 0 skipped.

- [ ] **Step 4: Write the workflow**

`.github/workflows/tests.yml`, triggered on `push` to `main` and `pull_request` to `main`. One job, `test`, on `ubuntu-latest`, matrix `python-version: ['3.9', '3.12']` — **quoted**, because an unquoted `3.10` is the float `3.1` and installs the wrong interpreter. Steps: `actions/checkout@v4`; `actions/setup-python@v5` with `cache: pip`; then exactly

```
pip install -e ".[api,mfa,monitoring,dev]" httpx
```

That line is verified to resolve. `httpx` is listed separately on purpose: three test modules use `fastapi.testclient.TestClient`, which needs it, and it appears only in `[dependency-groups].dev` (PEP 735), which `pip install -e ".[...]"` does not read. `apscheduler` comes from the `monitoring` extra for the same reason. Finally run `python -m pytest`. Do **not** install liboqs: the RSA-4096 fallback is the path CI should cover, the wheel needs a separate C library, and its marker restricts it to Python >= 3.10 so the 3.9 leg could not resolve it.

- [ ] **Step 5: Verify the workflow is valid YAML**

Run: `.venv/bin/python -c "import yaml; yaml.safe_load(open('.github/workflows/tests.yml')); print('valid')"`
Expected: `valid`.

- [ ] **Step 6: Read the real coverage number**

Run: `.venv/bin/python -m pytest -q 2>&1 | grep -E "^TOTAL"`
Expected: a `TOTAL ... NN%` line. Use that `NN` verbatim in the next step.

- [ ] **Step 7: Update the badge in `README.md`**

Replace `coverage-89%25-brightgreen` with the measured percentage from Step 6.

- [ ] **Step 8: Commit**

```bash
git add complychain/tests/test_crypto.py .github/workflows/tests.yml README.md
git commit -m "Make the crypto tests hermetic, add CI on 3.9 and 3.12, fix the badge"
```

- [ ] **Step 9: Push and confirm the run is green**

```bash
git push origin main
gh run watch --exit-status
```
Expected: exit status 0. `gh run watch` must not be piped into anything — a pipe reports the downstream command's exit code, not the run's.

---

## Out of scope

Recorded so they are not mistaken for oversights:

- **Audit entry signatures are never verified.** `AuditChainVerifier` checks hash linkage and, after Task 2, content integrity — but nothing validates the `sig` field against a public key. A party who can rewrite the file can recompute a self-consistent chain. Closing that needs a key-distribution decision and belongs in its own plan.
- **Duplicate-leaf ambiguity (CVE-2012-2459).** The duplicate-odd rule means some distinct leaf sequences share a root. Changing it would alter every stored root, which the Global Constraints forbid.
- **`_detect_common_beneficiary` was briefly suspected of being dead code.** It is called at `detection/graph.py:98` and is tested. No action.
