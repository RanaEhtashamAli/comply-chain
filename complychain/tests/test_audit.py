from hashlib import sha256

from complychain.audit_system import GLBAAuditor, SimpleMerkleTree


def test_log_transaction():
    auditor = GLBAAuditor()
    tx_data = {"amount": 100}
    signature = b"sig"
    audit_id = auditor.log_transaction(tx_data, signature)
    assert isinstance(audit_id, str)


def test_generate_report():
    auditor = GLBAAuditor()
    pdf = auditor.generate_report("daily")
    assert isinstance(pdf, bytes)
    assert pdf[:4] == b"%PDF" or pdf[:4] == b"\x25PDF"


def test_generate_report_monthly():
    auditor = GLBAAuditor()
    pdf = auditor.generate_report("monthly")
    assert isinstance(pdf, bytes)


def test_generate_report_incident():
    auditor = GLBAAuditor()
    pdf = auditor.generate_report("incident")
    assert isinstance(pdf, bytes)


def test_generate_report_unknown_type():
    auditor = GLBAAuditor()
    pdf = auditor.generate_report("quarterly")
    assert isinstance(pdf, bytes)


def test_calculate_coverage():
    auditor = GLBAAuditor()
    coverage = auditor.calculate_coverage()
    assert isinstance(coverage, int)
    assert 0 <= coverage <= 100


def test_load_chain_from_disk(tmp_path):
    auditor1 = GLBAAuditor(chain_dir=tmp_path)
    tx = {"amount": 5000, "ref": "TX001"}
    auditor1.log_transaction(tx, b"sig1")
    auditor1.log_transaction({"amount": 200}, b"sig2")

    auditor2 = GLBAAuditor(chain_dir=tmp_path)
    assert len(auditor2.audit_log) == 2
    assert auditor2.chain_hash == auditor1.chain_hash


def test_load_chain_restores_merkle_root(tmp_path):
    auditor1 = GLBAAuditor(chain_dir=tmp_path)
    auditor1.log_transaction({"amount": 1000}, b"sig")
    root1 = auditor1.calculate_merkle_root()

    auditor2 = GLBAAuditor(chain_dir=tmp_path)
    root2 = auditor2.calculate_merkle_root()
    assert root1 == root2


def test_merkle_tree_odd_leaves_padding():
    tree = SimpleMerkleTree(hashfunc=sha256)
    for i in range(3):
        tree.append(f"leaf{i}".encode())
    root = tree.merkle_root
    assert len(root) == 64


def test_merkle_tree_single_leaf():
    tree = SimpleMerkleTree(hashfunc=sha256)
    tree.append(b"only_leaf")
    assert len(tree.merkle_root) == 64


def test_chain_file_permissions(tmp_path):
    """Both the append-only log and the snapshot are owner-only."""
    import stat

    auditor = GLBAAuditor(chain_dir=tmp_path)
    auditor.log_transaction({"amount": 100}, b"sig")

    jsonl_file = tmp_path / "audit_chain.jsonl"
    assert jsonl_file.exists()
    assert stat.S_IMODE(jsonl_file.stat().st_mode) == 0o600

    auditor.flush_legacy_chain()
    chain_file = tmp_path / "audit_chain.json"
    assert chain_file.exists()
    assert stat.S_IMODE(chain_file.stat().st_mode) == 0o600


def test_merkle_tree_empty_root():
    """_update_root with no leaves should produce a deterministic hash of b'empty'."""
    tree = SimpleMerkleTree(hashfunc=sha256)
    assert len(tree.merkle_root) == 64


def test_load_chain_invalid_hex_sig(tmp_path):
    """A sig stored as non-hex string should fall back to .encode() without raising."""
    import json

    chain_file = tmp_path / "audit_chain.json"
    chain_file.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "tx": {"amount": 1},
                        "sig": "NOT_HEX_ZZ",
                        "id": "abc",
                        "prev_hash": "0" * 64,
                    }
                ],
                "chain_hash": "0" * 64,
            }
        )
    )
    auditor = GLBAAuditor(chain_dir=tmp_path)
    assert len(auditor.audit_log) == 1
    assert isinstance(auditor.audit_log[0]["sig"], bytes)


def test_load_chain_corrupted_file(tmp_path):
    """A totally corrupted chain file should be swallowed with a warning (not raise)."""
    chain_file = tmp_path / "audit_chain.json"
    chain_file.write_text("NOT JSON {{{")
    auditor = GLBAAuditor(chain_dir=tmp_path)
    assert auditor.audit_log == []


def test_save_chain_exception_does_not_raise(tmp_path, monkeypatch):
    """_save_chain error should be logged but not propagate."""
    import shutil

    auditor = GLBAAuditor(chain_dir=tmp_path)
    monkeypatch.setattr(
        shutil, "move", lambda *a, **kw: (_ for _ in ()).throw(OSError("disk full"))
    )
    auditor.log_transaction({"amount": 1}, b"sig")  # should not raise


def test_calculate_coverage_no_requirements(monkeypatch):
    """calculate_coverage returns 100 when GLBA_REQUIREMENTS is empty."""
    import complychain.audit_system as _as

    monkeypatch.setattr(_as, "GLBA_REQUIREMENTS", {})
    auditor = GLBAAuditor()
    assert auditor.calculate_coverage() == 100


def test_generate_report_many_entries_causes_page_break(tmp_path):
    """Enough audit entries trigger the y_pos < 100 page-break path in the PDF."""
    auditor = GLBAAuditor(chain_dir=tmp_path)
    for i in range(60):
        auditor.log_transaction({"amount": i, "ref": f"TX{i:04d}"}, b"sig")
    pdf = auditor.generate_report("daily")
    assert pdf[:4] in (b"%PDF", b"\x25PDF")


# ---------------------------------------------------------------------------
# SimpleMerkleTree — incremental root maintenance
#
# The tree used to rebuild itself from every leaf on each append, which made
# appending O(n) and the whole audit log O(n^2). These tests pin the root
# values against the original full-rebuild algorithm so the optimisation
# cannot change a single stored merkle_root: chains already on disk record
# their root per entry, and the verifier recomputes and compares them.
# ---------------------------------------------------------------------------


def _reference_root(leaves, hashfunc=sha256):
    """The original full-rebuild algorithm, kept as the oracle."""
    if not leaves:
        return hashfunc(b"empty").hexdigest()
    hashes = [hashfunc(leaf).digest() for leaf in leaves]
    while len(hashes) > 1:
        if len(hashes) % 2 == 1:
            hashes.append(hashes[-1])
        hashes = [
            hashfunc(hashes[i] + hashes[i + 1]).digest()
            for i in range(0, len(hashes), 2)
        ]
    return hashes[0].hex()


def test_root_matches_reference_at_every_prefix_length():
    import os
    import random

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


def test_duplicate_leaves_do_not_corrupt_the_root():
    tree, leaves = SimpleMerkleTree(), []
    for leaf in (b"x", b"x", b"x", b"y", b"x"):
        leaves.append(leaf)
        tree.append(leaf)
        assert tree.merkle_root == _reference_root(leaves)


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


# ---------------------------------------------------------------------------
# GLBAAuditor — append-only persistence
#
# _save_chain used to re-serialize every entry on every log_transaction, so
# writing n entries rewrote O(n^2) bytes: at 1,500 entries it pushed 679 KB
# per call and the run took 14s. Entries now append one line at a time.
# ---------------------------------------------------------------------------


def test_entries_survive_a_reopen(tmp_path):
    first = GLBAAuditor(chain_dir=tmp_path)
    ids = [first.log_transaction({"amount": i}, b"sig") for i in range(5)]

    second = GLBAAuditor(chain_dir=tmp_path)
    assert [e["id"] for e in second.audit_log] == ids
    assert second.chain_hash == first.chain_hash
    assert second.merkle_tree.merkle_root == first.merkle_tree.merkle_root


def test_signatures_round_trip_as_bytes(tmp_path):
    GLBAAuditor(chain_dir=tmp_path).log_transaction({"amount": 1}, b"\xde\xad\xbe\xef")
    reopened = GLBAAuditor(chain_dir=tmp_path)
    assert reopened.audit_log[0]["sig"] == b"\xde\xad\xbe\xef"


def test_legacy_json_only_chain_still_loads(tmp_path):
    """A deployment upgrading from 3.1.0 has audit_chain.json and no JSONL."""
    first = GLBAAuditor(chain_dir=tmp_path)
    first.log_transaction({"amount": 1}, b"sig")
    first.flush_legacy_chain()
    (tmp_path / "audit_chain.jsonl").unlink()

    second = GLBAAuditor(chain_dir=tmp_path)
    assert len(second.audit_log) == 1
    assert second.chain_hash == first.chain_hash
    # and it migrates forward so the next start is cheap
    assert (tmp_path / "audit_chain.jsonl").exists()


def test_a_truncated_final_line_does_not_destroy_the_chain(tmp_path):
    auditor = GLBAAuditor(chain_dir=tmp_path)
    for i in range(4):
        auditor.log_transaction({"amount": i}, b"sig")
    jsonl = tmp_path / "audit_chain.jsonl"
    jsonl.write_text(jsonl.read_text() + '{"id": "half-writ')

    reopened = GLBAAuditor(chain_dir=tmp_path)
    assert len(reopened.audit_log) == 4


def test_legacy_snapshot_is_written_on_flush_and_verifies(tmp_path):
    from complychain.verification import AuditChainVerifier

    auditor = GLBAAuditor(chain_dir=tmp_path)
    for i in range(3):
        auditor.log_transaction({"amount": i}, b"sig")
    auditor.flush_legacy_chain()
    assert (tmp_path / "audit_chain.json").exists()
    assert AuditChainVerifier(audit_dir=tmp_path).verify().ok is True


def test_read_chain_prefers_the_append_only_log(tmp_path):
    from complychain.audit_system import read_chain

    auditor = GLBAAuditor(chain_dir=tmp_path)
    auditor.log_transaction({"amount": 1}, b"sig")
    auditor.flush_legacy_chain()
    auditor.log_transaction({"amount": 2}, b"sig")
    # The snapshot is one entry stale; read_chain must not return the stale one.
    assert len(read_chain(tmp_path)["entries"]) == 2


def test_read_chain_on_an_empty_directory(tmp_path):
    from complychain.audit_system import chain_exists, read_chain

    assert chain_exists(tmp_path) is False
    assert read_chain(tmp_path)["entries"] == []


def test_logging_throughput_is_not_quadratic(tmp_path):
    import time

    def elapsed(n, directory):
        auditor = GLBAAuditor(chain_dir=directory)
        start = time.perf_counter()
        for i in range(n):
            auditor.log_transaction({"amount": i}, b"sig")
        return time.perf_counter() - start

    small = elapsed(250, tmp_path / "a")
    large = elapsed(2000, tmp_path / "b")
    # 8x the entries; quadratic would be ~64x. Allow 20x for noise.
    assert large < max(small * 20, 1.0)
