# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.2.3] - 2026-12-12

The lint job in CI carried `continue-on-error: true`, so every run
reported success while mypy failed inside it — 1452 errors across 84
files. The flag is gone and the backlog is cleared, which surfaced the
defects below. 3.2.2 is otherwise unaffected; nothing here changes an
API signature.

### Fixed

- **Slack and webhook emitters shared one variable.** `_rebuild_emitters`
  assigned a `WebhookEmitter` and then a `SlackEmitter` to the same name,
  so `_emitters["slack"]` registered whichever had been assigned last.
  With both a webhook URL and a Slack URL configured, one of the two
  destinations silently received nothing.
- **A non-RSA key reached the signing primitives.**
  `load_pem_private_key` and `load_pem_public_key` return whichever key
  type the PEM holds, and `sign()`/`verify()` applied RSA-PSS padding
  regardless. A DSA or EC key produced an `AttributeError` or an opaque
  `TypeError` from inside `cryptography`; both paths now raise
  `KeyValidationError` naming the type they were given.
- **`QuantumSafeSigner.verify`'s `public_key` parameter** was annotated
  `bytes` with a `None` default, as was `AuditChain.__init__`'s
  `chain_dir` and seven `typer` options in the CLI.
- **The audit chain snapshot was returned straight from `json.loads`**
  under a declared `dict` return type. A snapshot file holding a JSON
  array or string would have been handed back as chain state.
- **`POST /verify` could not fall back to the institutional key.** Its
  `public_key` upload was annotated `UploadFile` with a `File(None)`
  default; FastAPI passes `None` when the upload is omitted.
- **`ConfigManager._lock`** is assigned through the `cls._instance` alias
  in `__new__`, so no checker could see it; and `get()`'s dotted-path
  walk had its non-dict branch — the one handling a path that runs
  through a scalar — treated as unreachable.
- **Three double-checked-locking singletons** (detection, AML graph,
  monitor scheduler) tested the global directly, which made the
  inside-the-lock recheck — the one that catches another thread having
  built the object while this one waited — read as dead code. The fast
  path now reads into a local.

### Changed

- The `lint` job gates again. mypy, ruff and black are clean across 130
  files.
- CI measures coverage, with `--cov-fail-under=90`. The README badge
  claimed 93% with nothing computing the number; the measured figure is
  91.85%, and the badge now says 92%. A Tests badge is added.
- Removed `setup.py`. `pyproject.toml`'s `[project]` table is what
  setuptools reads, so the file was inert — but it carried a different
  description, an **uncapped** `reportlab>=4.0.0` (the metadata that made
  3.2.1 un-importable on 3.9), and a Poetry-style
  `"pqcrypto (>=0.3.4,<0.4.0)"` that is not valid PEP 508.
- `[tool.mypy] python_version` 3.9 → 3.10; mypy no longer accepts
  anything lower and was silently checking against the running
  interpreter.

### Note

3.2.1 is yanked on PyPI: it cannot be imported on Python 3.9.

## [3.2.2] - 2026-12-12

### Fixed

- **`pip install complychain` was broken on Python 3.9, the version
  `pyproject.toml` declares as the floor.** 3.2.1 shipped with
  `Requires-Dist: reportlab>=4.0.0`. reportlab 5.1.0 declares
  `requires_python ">=3.9,<4"` but raises
  `ImportError("reportlab requires Python 3.10+")` from its `__init__`, so pip
  resolved it happily on 3.9 and then every import of this package failed. The
  dependency is now capped below 5.1.0 by environment marker for
  `python_version < "3.10"`.

  The cap itself landed in the repository before 3.2.1 was released, but that
  release was built from an earlier working tree and the metadata went out
  without it. 3.2.2 is built from the tagged commit.

- **`create_app()` raised `NameError` instead of the install instructions when
  FastAPI is absent.** The import error was caught as `except ImportError as
  _exc` and re-raised with `from _exc` inside the fallback `create_app`.
  Python unbinds the `as` name when the handler exits, so the reference was
  dead by the time anyone called it. The cause now lives in a module-level
  name.

- **Every `raise` inside an `except` now chains its cause** (49 sites). A 500
  from the REST API carries the traceback that produced it rather than
  discarding it.

- Three Python 3.9 test failures that only became visible once that CI leg
  could run at all: `tomllib` is stdlib from 3.11 only,
  `sys.stdlib_module_names` from 3.10 only, and a `caplog` assertion that
  depended on whether `setup_logging()` had already disabled propagation on
  the `complychain` logger earlier in the session.

### Changed

- `typing.List`/`Dict` replaced with `list`/`dict` throughout (PEP 585, which
  is available at runtime from 3.9). PEP 604 unions are deliberately *not*
  adopted: `X | None` is not valid at runtime on 3.9.
- The package is now Black-formatted and passes `ruff check` with no findings.
  Both were already in CI but had never passed, so the backlog is cleared in
  one pass rather than spread through later diffs.

### Notes

- No behavioural change to signing, verification, scanning, the audit chain or
  any compliance engine. 1067 tests pass on 3.9 and 3.12.

## [3.2.1] - 2026-12-11

### Fixed

- **RSA-4096 signing was 64x slower than it needed to be.** `sign()` called
  `load_pem_private_key` on every invocation. For a 4096-bit key that parse
  costs roughly 310ms, against a signing primitive of 5.4ms: 297ms per
  signature, 98% of it re-parsing the same key. The parsed key is now cached,
  with invalidation keyed on the identity of the key bytes so that
  `generate_keys`, `load_keys` and PEM import all invalidate it without
  needing to know the cache exists. **297ms to 4.6ms.**

  Two regression tests cover it. The important one rotates the key underneath
  a signer that has already signed and asserts the new signature verifies
  under the new public key and *not* under the old: if that invalidation ever
  breaks, the signer would keep signing with a rotated-out key and report
  success while verifiers rejected the result.

  This affects the RSA fallback path only. ML-DSA-65 signing was already
  0.10ms and is unchanged.

### Documentation

- Research paper V3 published, superseding the V2 Zenodo record. It corrects
  a reference citing Dilithium3 as NIST FIPS 203 (FIPS 203 is ML-KEM; ML-DSA
  is FIPS 204), reports the audit verification defect fixed in 3.2.0 and why
  a verifier tested only against well-formed input establishes nothing, and
  withdraws two performance figures that measured the implementation where
  they purported to measure the algorithms.
  Concept DOI: 10.5281/zenodo.16193772

## [3.2.0] - 2026-12-11

### Fixed

- **Audit chain tamper-evidence did not work.** `audit_verifier` computed an
  expected chain hash and discarded it, taking `prev_hash` from the entry's
  own stored `hash` field, and read `merkle_root` from the entry rather than
  recomputing it. Editing any recorded transaction payload went undetected:
  changing an amount from `100` to `9999999` returned `ok=True` with no
  findings. `verify()` now rebuilds the Merkle root from the stored payloads
  and recomputes each expected chain hash.
- API keys were compared with `==`, which short-circuits on the first
  differing byte and leaks key length and prefix through timing. Now
  `secrets.compare_digest`.
- The API reported a hardcoded version `"3.0.0"` while the package was 3.1.0.
  Both now derive from `complychain.__version__`.
- `crypto_engine` caught bare `Exception` around the liboqs import, hiding
  real failures as "no liboqs, falling back to RSA", and again around
  signature verification, where any error became a silent `False`.

### Added

- `read_chain(audit_dir)` and `chain_exists(audit_dir)` in `audit_system`: a
  single reader that five call sites now share, so none serves stale
  compliance evidence.
- `GLBAAuditor.flush_legacy_chain()` writes the legacy `audit_chain.json`
  snapshot on demand.
- `AuditVerificationResult.content_tampered`, listing entries whose payload
  no longer matches the chain. Reports cascade by design: the Merkle root is
  cumulative, so editing entry 0 of 3 flags all three.
- `complychain.api.auth.keys_match()` for constant-time key comparison.
- A startup warning when `COMPLYCHAIN_API_KEY` is unset and the API therefore
  authenticates nothing.
- `complychain.__version__`, read from installed package metadata.
- CI: a GitHub Actions test workflow, which this repository did not have.

### Changed

- `SimpleMerkleTree` caches levels and appends incrementally instead of
  rebuilding every level per append, which was O(n) per append and O(n^2) to
  build a chain. Roots are bit-identical, verified over 500 prefixes.
  1500 transactions: 14.09s -> 0.06s.
- Audit entries append to a JSONL file rather than rewriting a full snapshot
  per transaction. Cold load drops from 0.74s to 0.020s. **`audit_chain.json`
  is no longer written on every transaction**; it is still read as a fallback
  and written by `flush_legacy_chain()`.

### Documentation

- Corrected claims the code does not support, in the white paper and in the
  1.0.0 entry below, left in place since that release:
  - "NIST FIPS 203" for Dilithium3 was the wrong standard. FIPS 203 is
    ML-KEM, a key encapsulation mechanism; ML-DSA is **FIPS 204**.
  - "FIPS 140-3 Level 1 security certification" claimed a CMVP validation
    this project has never held. It follows Level 1 zeroization and memory
    practices, which is not a validation.
  - "Dilithium Level 3 (128-bit quantum security)" was inconsistent:
    ML-DSA-65 is NIST security category 3.
  - "Tamper-proof" overstated a local hash chain with no distribution and no
    consensus. Now "tamper-evident", with the limits stated explicitly.
  - "Annual License Cost ~$9,999" against a "$100,000+" competitor described
    a product that does not exist. Removed with the unsourced baselines.
  - "GLBA 314.4 full subsection coverage" was 13 of 16.
  The original wording is preserved in git history.
- White paper rewritten against the current release and reframed around the
  federal post-quantum migration mandate. It was two major versions out of
  date, listing SOC 2, PCI-DSS, Falcon, a dashboard and event-stream
  connectors as future roadmap when all ship today, and omitting graph AML
  detection, SAR generation, explainability, SIEM export, key rotation,
  evidence packaging and the REST API entirely. Source is now
  `docs/white-paper.md`, rendered by `docs/build_white_paper.py`; the
  previous PDF was a Google Docs export that could not be diffed.
- `CITATION.cff` carried version 1.0.0, a stale 2025 date, a placeholder
  ORCID and a placeholder DOI (`10.5281/zenodo.0000000`) resolving to
  nothing. Placeholders removed.

## [3.1.0] - 2026-12-06

Everything below landed after 3.0.0 was published and is in the shipped
`complychain` package. Frontend, Docker and deploy work from the same period
is not part of this distribution.

### Added

- REST API endpoints covering the rest of the library surface: `/sign` and
  `/verify`, `/keys/*` and `/key-rotation/*`, `/generate-sar`,
  `/audit/report` and `/audit/evidence`, `/monitor` (persisted across
  restarts), `/sanctions-status`, `/compliance/show`, `/rules/validate`,
  `/benchmark`, and `/train-model` with an isolated model path.
- `KeyRotationManager.generate()` and `import_key()`.
- `MonitoringScheduler.restore_job()`, so persisted jobs are rehydrated on
  startup.
- CORS middleware, including PUT, so rules and subscribers can be saved from
  a browser client.
- ML-DSA-65 support, honouring the algorithm a PEM declares.
- MFA, change-management and training controls assessed from the
  application's own state, and surfaced to the SOC 2, HIPAA and PCI-DSS
  assessments.
- `pyotp` is now a runtime dependency: MFA enrolment cannot work without it.

### Fixed

- `KeyRotationManager.rotate()` crashed.
- Evidence packages could be emitted unsigned, and sanctions status could
  report a false result.
- SIEM export, transaction-type handling and report downloads.
- Signing-error messages are kept ASCII so the HTTP header is readable.
- Durable state is written to the mounted volume rather than ephemeral disk.
- `receiver` is read as the beneficiary, and the scanner no longer advertises
  fields it does not use.
- A rule that scores nothing now warns instead of passing silently.

### Documentation

- Added the live app link, and repointed `Documentation` away from
  `https://complychain.readthedocs.io`, which returns 404 and was never set
  up, to the GitHub wiki.

> Note: the 2.0.0 and 3.0.0 releases are on PyPI but were never recorded
> here, so this file jumps from 1.0.0 to 3.1.0. Their contents are in the
> git history rather than reconstructed after the fact.

## [1.0.0] - 2024-01-07

### Added
- **Enterprise-grade GLBA compliance toolkit** with quantum-safe cryptography
- **Quantum-safe cryptography** using NIST FIPS 204 ML-DSA-65 (Dilithium3),
  NIST security category 3
- **ML-based threat detection** with Isolation Forest anomaly detection
- **Blockchain-style audit trails** with Merkle root verification
- **Modern CLI interface** using Typer with rich output
- **Comprehensive configuration management** with YAML and environment variables
- **Secure key management** with AES-GCM-256 encryption and OWASP 2024 parameters
- **Memory protection** with secure zeroization and locking
- **Comprehensive test suite** with 80%+ coverage
- **Docker support** with multi-stage builds and security hardening
- **Performance benchmarking** with cost analysis vs. legacy vendors

### Security
- Key zeroization and secure memory handling modelled on FIPS 140-3 Level 1
  practices. This is **not** a CMVP-validated cryptographic module and carries
  no FIPS 140-3 validation.
- **OWASP 2024** security parameters (SCRYPT_N=16384, SCRYPT_R=8)
- **Weak key detection** and pattern analysis
- **Atomic file operations** preventing corruption
- **File permission hardening** (0o600)
- **Memory zeroization** using ctypes.memset
- **Audit log integrity** with cryptographic signatures

### Compliance
- **Full GLBA §314.4 implementation**:
  - §314.4(c)(1): Data encryption and threat detection
  - §314.4(c)(2): Access controls and quantum-safe crypto
  - §314.4(c)(3): Device authentication and validation
  - §314.4(b): Audit trails and monitoring
  - §314.4(d): Incident response and alerting
  - §314.4(f): Employee training and compliance
- **FinCEN BSA integration** for sanctions screening
- **Automated compliance reporting** with PDF generation

### CLI Commands
- `complychain scan` - Transaction threat scanning
- `complychain sign` - Quantum-safe file signing
- `complychain verify` - Signature verification
- `complychain report` - Compliance report generation
- `complychain audit verify` - Audit log integrity verification
- `complychain key rotate` - Cryptographic key rotation
- `complychain train-model` - ML model training
- `complychain compliance show` - Compliance status display
- `complychain benchmark` - Performance benchmarking

### Architecture
- **Modular design** with separate detection, crypto, and config modules
- **Custom exception hierarchy** for better error handling
- **Centralized logging** with configurable levels
- **Type hints** throughout codebase
- **Comprehensive documentation** with examples

### Performance
- **10x faster** transaction scanning (<50ms vs 500ms)
- **5x faster** signature generation (<100ms vs 500ms)
- **24x faster** audit report generation (<5s vs 2min)
- **90% cost reduction** vs legacy vendor solutions

### Development
- **Modern Python packaging** with pyproject.toml
- **GitHub Actions CI/CD** with automated testing and deployment
- **Code quality tools**: black, ruff, mypy
- **Security scanning**: bandit, safety
- **Coverage reporting** with Codecov integration

## [0.1.0] - 2024-01-01

### Added
- Initial release with basic GLBA compliance functionality
- Basic threat scanning capabilities
- Simple cryptographic operations
- Basic audit logging
- Initial CLI interface

---

## Version History

### Version 1.0.0 (Current)
- **Production-ready** enterprise compliance toolkit
- **Quantum-safe security** with NIST FIPS 204 (ML-DSA-65)
- **Comprehensive testing** and documentation
- **Modern development practices** and CI/CD

### Version 0.1.0 (Legacy)
- **Proof of concept** implementation
- **Basic functionality** for GLBA compliance
- **Simple architecture** and limited features

---

## Migration Guide

### From 0.1.0 to 1.0.0

#### Breaking Changes
- CLI interface has been completely redesigned with Typer
- Configuration system now uses YAML files
- Package structure has been modularized

#### Migration Steps
1. **Update installation**:
   ```bash
   pip install --upgrade complychain
   ```

2. **Update CLI commands**:
   - Old: `complychain scan tx.json`
   - New: `complychain scan --file tx.json`

3. **Create configuration**:
   ```bash
   # Copy config.yaml to your project
   cp config.yaml ./my-config.yaml
   ```

4. **Update imports** (if using as library):
   ```python
   # Old
   from complychain.threat_scanner import GLBAScanner
   
   # New (same, but with enhanced functionality)
   from complychain.threat_scanner import GLBAScanner
   ```

#### New Features
- **Quantum-safe cryptography** is now the default
- **ML threat detection** is automatically enabled
- **Audit log verification** ensures data integrity
- **Performance benchmarking** helps optimize deployment

---

## Support

For support and questions:
- **Documentation**: https://complychain.readthedocs.io
- **Issues**: https://github.com/RanaEhtashamAli/comply-chain/issues
- **Discussions**: https://github.com/RanaEhtashamAli/comply-chain/discussions
- **Email**: team@complychain.org

---

## Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

---

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details. 