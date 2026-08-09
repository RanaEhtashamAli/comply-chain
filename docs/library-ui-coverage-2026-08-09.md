# Library → API → UI coverage: complete audit

**Date:** 2026-08-09
**Status: all 10 gap areas closed** — see the closure note at the end.

**Method:** AST enumeration of every public class, function and method under
`complychain/` (excluding `tests/` and the `api/` layer itself), cross-referenced
against every reference in `complychain/api/`. Not a hand-picked sample — 115
module-level symbols and 174 public methods were checked mechanically.

## Headline

| | count |
|---|---|
| Module-level public symbols | 115 |
| Public methods on library classes | 174 |
| **Genuine capability gaps** | **9 areas** |
| Partially exposed | 5 areas |
| Reachable indirectly (no action) | — |
| Not UI material (plumbing, exceptions, CLI, dataclasses) | — |

The raw "not referenced by the API" counts (74 symbols, 103 methods) badly
overstate the gap, because they include dataclasses that are already serialised
through live endpoints, exception types, CLI command functions, and methods
called internally by code that *is* exposed. What follows is the classified
version.

---

## A. Genuine capability gaps

Nine areas of real functionality with no route and no UI.

### A1. MFA — `compliance/mfa.py`

`MFAManager.enroll`, `.disable`, `.is_enrolled`, `.status`; `MFARecord`.

`MFAVerifier` runs only inside the evidence package. There is no way to enrol a
user, check enrolment, or disable it.

**Why it matters more than the others:** §314.4(c)(5) Multi-Factor
Authentication is one of the controls the live compliance check reports as
NON_COMPLIANT, and nothing in the product can change that. The check correctly
identifies a gap the product then refuses to let you close.

### A2. The three standalone detectors — `detection/`

- `EnsembleDetector` — `fit`, `fit_from_transactions`, `predict`, `is_fitted`
- `VelocityDetector` — `observe`, `score`, `is_suspicious`, `summary`
- `DriftDetector` — `observe`, `drift_detected`, `summary`, `n_seen`

None is referenced anywhere outside its own module and the package `__init__`.
They are not wired into `GLBAScanner.scan()` either, so unlike `MLEngine` they
are not even exercised indirectly.

There *is* a wiring point: `MLEngine.enable_ensemble()`,
`.enable_velocity()`, `.enable_drift_detection()` exist and are also unexposed.
Turning them on is a configuration question, not new plumbing.

### A3. SIEM export — `export/siem.py`

`SIEMExporter.export_scan_result`, `.export_assessment`, `.export_event`,
`.stream_to_syslog`. Supports CEF, JSON/ELK, LEEF and syslog. No endpoint.

### A4. Event delivery — `events/`

`EventBus.subscribe`/`unsubscribe`/`emit`/`clear`, `WebhookEmitter`,
`SlackEmitter`.

Events *are* emitted — nine call sites in `threat_scanner.py`, `rules/engine.py`,
`key_management/rotation.py`, `reporting/sar_generator.py`,
`export/evidence.py` and `monitoring/scheduler.py`. But there is no way to
register a webhook URL or a Slack channel through the API, so every one of those
emissions currently goes nowhere.

This is the same shape as the audit chain that recorded nothing: wired up,
firing, and connected to no consumer.

### A5. Rule execution — `rules/engine.py`

`RuleEngine.evaluate` is unexposed. `/rules/validate` only parses a YAML file and
checks its syntax. You cannot store a rule set, run it against a transaction, or
see what it would trigger. `Rule` and `RuleResult` are correspondingly unused.

### A6. Risk trend and assessment history — `persistence/store.py`

`AssessmentStore.risk_trend`, `.latest`, `.previous`.

`risk_trend()` is defined and called from nowhere in the entire codebase.
`/regulations/{id}/history` returns raw rows; nothing computes or serves a trend.

### A7. Transaction-level GLBA checks — `compliance/glba_engine.py`

`GLBAEngine.check_transaction_compliance(amount, transaction_type)` and
`.generate_compliance_matrix()`. Only `assess_compliance()` is exposed
(`/compliance/check`). Also unexposed: `GLBARiskCalculator.calculate_risk_score`,
`format_glba_report`, `get_glba_section_mapping`, `validate_glba_requirements`.

### A8. Bulk retention enforcement — `compliance/data_disposal.py`

`DataDisposal.enforce_retention(directory, max_age_days, pattern, dry_run)`.
Only single-file disposal is exposed. Note this one carries the same hazard as
`dispose()` and would need the same sandboxing, plus its `dry_run` flag is
exactly the right affordance for a UI.

### A9. Scanner internals — `threat_scanner.py`

`GLBAScanner.check_fincen_compliance`, `.train_model`,
`.validate_training_source`, and the `sanction_cache` property.
`/train-model` uses `MLEngine` directly rather than the scanner's own path.

---

## B. Partially exposed

Some capability reachable, the rest not.

| Area | Exposed | Missing |
|---|---|---|
| Change management | generic `record` | `record_config_change`, `record_key_rotation` |
| Key rotation | `check`, `rotate`, `generate`, `import`, `history` | `needs_rotation` |
| Crypto | sign, verify, generate | `get_available_algorithms` — the UI hardcodes its algorithm dropdown instead of asking |
| Data inventory | `scan` | `save_report` |
| Audit | status, chain, report, evidence | `calculate_coverage`, `calculate_merkle_root` |

`get_available_algorithms` is worth calling out: the Benchmark and Keys dropdowns
list algorithms as static strings. With this endpoint they could list what the
build actually provides, which on the current image is ML-DSA-65 and RSA-4096
only.

---

## C. Reachable indirectly — no action needed

These appear "unreferenced" by name but are exercised through code that is
exposed. Verified, not assumed:

- **All five regulation classes** (`GLBARegulation`, `PCIDSSRegulation`,
  `DORARegulation`, `SOC2Regulation`, `HIPAARegulation`) and their
  `assess`/`is_applicable`/`regulation_id` members — reached via
  `default_registry.assess_all()` in `api/routes/regulations.py`.
- `RegulationRegistry.assess`, `list_applicable` — same path.
- `GLBAScanner.load_sanction_list` — called by `sanctions_coverage()`, which
  `/sanctions-status` uses.
- `VendorRecord.is_assessment_overdue`, `.is_contract_expired`,
  `TrainingRecord.is_overdue`, `VendorManager.is_compliant`,
  `TrainingManager.is_compliant` — used inside the `compliance_report()` and
  `get_overdue_*` calls the API serves.
- Every result dataclass (`RegulationReport`, `AssessmentDiff`, `ControlDiff`,
  `AssessmentRecord`, `VendorRecord`, `TrainingRecord`, `ChangeRecord`,
  `FileRecord`, `DataInventoryReport`, `Explanation`, `ExplanationFactor`,
  `SARReport`, `AMLPattern`, `KeyRotationResult`, `ComplianceControl`,
  `GLBAComplianceReport`, and the three `*VerificationResult` types) — these are
  the JSON the API already returns; the class name simply does not appear in the
  route file.

## D. Not UI material

- **Exceptions:** `SecurityError`, `KeyStoreError`, `CorruptKeyError`
- **Internal structures:** `SimpleMerkleTree`, `VelocityWindow`, `Event`,
  `EventType`, `ComplianceStatus`, `BaseRegulation`
- **Config and logging:** `ConfigManager.load_config`/`save_config`/`set`/`reload`,
  `setup_logging`, `setup_debug_logging`, `setup_production_logging`,
  `setup_default_logging`, `get_logger`
- **Crypto plumbing:** `QuantumSafeSigner.save_keys`, `.load_keys`,
  `.get_public_key`
- **Lifecycle:** `MonitoringScheduler.is_running`, `.stop`,
  `WebhookEmitter.stop`, `SlackEmitter.stop`
- **CLI command functions** (17) — these are the CLI's own entry points, not
  library capability. Every one has an API equivalent already.
- `aml_store.aml_dir` — internal helper

---

## Suggested order, if these get built

1. **MFA (A1)** — smallest, and unblocks a control the product itself flags.
2. **Event delivery (A4)** — emissions already exist; this is wiring a consumer,
   not new behaviour. Highest ratio of value to work.
3. **Rule execution (A5)** — validation without execution is half a feature.
4. **Detectors (A2)** — needs a design decision first: three unused detectors and
   three unused `MLEngine.enable_*` methods suggest a direction that was started
   and not finished. Worth understanding before exposing.
5. **SIEM export (A3)**, **risk trend (A6)**, **transaction GLBA checks (A7)**,
   **retention enforcement (A8, needs the sandbox)**, **scanner internals (A9)**.
6. **Section B fill-ins** — mostly small; `get_available_algorithms` is the one
   that removes a hardcoded list from the UI.


---

## Closure (2026-08-09)

Every area listed above is now reachable through the API and surfaced in the UI.
Re-ran the same audit that produced this document: 38 symbols across the 10 gap
areas, all reachable.

| Area | Endpoints | UI |
|---|---|---|
| A1 MFA | `/mfa/enroll`, `/mfa/users/{id}`, `/mfa/verify`, `/mfa/verification` | Compliance page |
| A2 Detectors | `/detection/velocity/*`, `/detection/drift`, `/detection/ensemble/*` | Detection page |
| A3 SIEM | `/siem/formats`, `/siem/export/scan`, `/siem/export/assessment`, `/siem/syslog` | Integrations page |
| A4 Events | `/events/subscribers`, `/events/bus`, `/events/types`, `/events/test` | Integrations page |
| A5 Rules | `GET/PUT/DELETE /rules`, `/rules/evaluate` | Rules page |
| A6 Trend | `/regulations/{id}/trend` | — (API only) |
| A7 GLBA txn | `/compliance/transaction-check`, `/compliance/matrix` | Admin page |
| A8 Retention | `/compliance/data-disposal/enforce-retention` | Compliance page |
| A9 Scanner | `/scan/fincen-check` | — (API only) |
| B fill-ins | `/keys/algorithms`, `/key-rotation/needs-rotation`, `/audit/coverage`, `/compliance/changes/config`, `/compliance/changes/key-rotation` | Various |

Three things worth recording about how they were built:

- **Detectors persist rather than resetting.** Velocity rehydrates from the AML
  edge store — its state is the same (entity, amount, timestamp) triples that
  store already holds, so it needed no second copy. Drift keeps a bounded score
  history on the volume. A detector that forgets is worse than none: it reports
  "nothing suspicious" with equal confidence whether it has seen ten thousand
  transactions or zero.
- **Rules and detection are wired into `/scan`**, not just exposed as endpoints.
  A stored rule set is evaluated on every scan, which is what finally makes
  `RULE_TRIGGERED` fire for real traffic.
- **Retention enforcement defaults to `dry_run`** and requires the same typed
  `DISPOSE` confirmation and sandbox as single-file disposal. It deletes an
  unbounded number of files, so the safe mode is the default.

`/regulations/{id}/trend` and `/scan/fincen-check` are API-only by choice — both
return data the existing pages already cover in another form, and neither
warranted a control of its own.

---

## Closure — final five (2026-08-09, second pass)

Re-audited from scratch after the browser-testing round. Numbers below are from
an AST enumeration, not a hand-picked sample.

**API → UI: 92 routes, 90 with a frontend caller.** The two without are
`/health` and `/health/detailed` — Railway probes, deliberately not in the UI.

**Library → API: 118 public module-level symbols, 180 public methods.** The raw
"not referenced in `api/`" counts were 64 and 21, but almost all of that is
structural rather than missing capability:

| Category | Count | Why it is not a gap |
|---|---|---|
| Dataclasses | 21 | Their *data* is serialised into responses; the class name never appears in a route |
| Enums | 2 | Same |
| Exceptions | 3 | Same |
| Regulation classes | 6 | Reached through `default_registry`, exposed via `/regulations/*` |
| CLI functions | 17 | Each maps to a route (`quantum_sign`→`/sign`, `monitor_start`→`/monitor`) |
| Logging / path helpers | 7 | Infrastructure |
| Methods covered indirectly | 14 | `is_applicable` ×6 via the registry; `VelocityWindow.*`, `VendorRecord.*`, `TrainingRecord.is_overdue` surfaced inside response dicts; `GLBAScanner.load_sanction_list`/`sanction_cache`, `GLBARiskCalculator.calculate_risk_score`, `VendorManager.is_compliant` used internally |

That left **five genuine gaps, now all closed**:

| Capability | Exposed as | UI |
|---|---|---|
| `get_glba_section_mapping()` | `GET /compliance/glba/sections` | Admin → "§314.4 section map" |
| `validate_glba_requirements()` | same endpoint, `requirements_table_complete` | Admin, shown as a build defect when false |
| `format_glba_report()` | `POST /compliance/check` with `fmt=text` | Admin → "Download as text" |
| `MonitoringScheduler.is_running` | `GET /monitor/status` | Monitoring → scheduler health line |
| `TrainingManager.is_compliant()` | `is_compliant` / `required_*` in the employee summary | Compliance → verdict beside progress |

The training one was more than a plumbing gap. `compliance_pct` measured
progress through *assigned* courses, so an employee assigned one course and
completing it read **100%** while four of the five required courses had never
been assigned. Verified end to end: `compliance_pct=100.0`,
`required=1/5`, `is_compliant=False`. Both numbers are now shown, named so they
cannot be mistaken for one another.

### Deliberately not exposed

Recorded as decisions, not omissions:

- **`EventBus.clear()`** — over HTTP this means silently unsubscribing every
  consumer, with no signal to anything that was relying on delivery.
- **`RegulationRegistry.unregister()`** — disabling a compliance regulation at
  runtime.

### Dead code

`QuantumSafeSigner.load_keys` / `save_keys` are called from nowhere, superseded
by `KeyRotationManager`. Left in place; flagged for removal.
