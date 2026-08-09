# Browser test findings — 2026-08-09

Second agent-driven pass over the deployed app, covering the pages added since the
first round (Compliance, AML, Detection, Rules, Integrations) and re-testing the
older ones. The first round is in `browser-test-findings-2026-08-08.md`.

Nine defects. Every one of them was invisible to the test suite and to static
analysis, because in each case the code did call the thing it was supposed to
call — it just never worked when a browser did it, or it computed the wrong
answer from correctly-plumbed inputs.

| # | Severity | Area | Defect | Status |
|---|----------|------|--------|--------|
| B1 | High | CORS | `PUT` missing from `allow_methods`, so saving rules and event subscribers failed preflight and never reached the server | Fixed |
| B2 | High | SIEM export | Assessment risk (0–1) fed to formatters expecting 0–100: a NON_COMPLIANT assessment exported as `risk=0`, severity 0, outcome `success` | Fixed |
| B3 | High | SIEM export | Event risk lives inside `payload`, one level below where the formatters look — a `threat_detected` carrying `risk_score: 85` exported as `risk=0` | Fixed |
| B4 | High | MFA | `pyotp` declared only under `dev`/`test`; the image installs `[api,monitoring,quantum]`, so every enrolment returned 400 in production while the suite stayed green | Fixed |
| B5 | High | GLBA thresholds | `check_transaction_compliance` ignored `transaction_type` — a $15,000 wire was flagged `CASH_TRANSACTION`, `STRUCTURED_TRANSACTION` and `HIGH_RISK_CUSTOMER` at once | Fixed |
| B6 | Medium | Compliance controls | MFA, change-management and training controls read env vars only, so using the product's own features could never satisfy them (all five regulations) | Fixed |
| B7 | Medium | Downloads | `<a href>` to the API cannot carry the API-key header: "Download public key" and "Export GEXF" both returned 401 and opened a JSON error | Fixed |
| B8 | Medium | Scanner | Placeholder advertised `currency` and `receiver`, neither of which the scanner reads — a cash transaction entered as taught scored no CTR requirement | Fixed |
| B9 | Low | Persistence | Three modules still carried the `Path('')`-is-truthy bug that lost the audit chain (MFA secrets, training records, change log) | Fixed |

Plus two presentational fixes: the vendor table now shows contract requirements
(the field that decides compliance, previously invisible), and the retention
preview no longer names a file after that file has been disposed of.

---

## The pattern

The first round's theme was *nothing had yet forced the system to prove it
worked*. This round's is narrower and sharper:

**Every one of these passed an API-to-UI coverage audit.** The frontend calls
`PUT /rules`. It calls `/keys/public`. `pyotp` is imported and the MFA tests
pass. `transaction_type` is accepted by the endpoint and sent by the form. On
paper the wiring is complete in all four cases.

What the audit could not see is that the preflight failed, the header was never
sent, the dependency was absent from the image, and the parameter was dropped on
the floor after arrival. Those are only observable by doing the thing: clicking
the button in a browser, or reading the number that comes back and asking
whether it is the right number.

B2 is the sharpest example. The SIEM export ran, returned 200, produced
well-formed CEF, and every existing test passed — because the tests asserted
`line.startswith("CEF:0|")`. The line it produced said a failing compliance
assessment was the lowest-severity event the format can represent. A test that
checks the shape of an output cannot tell you the output is wrong.

---

## Verification

- Python suite: **1018 passing** (was 986 at the start of this round).
- Playwright matrix: **165 passed, 1 flaky** (a firefox checkbox timing issue
  that passed on retry) across chromium, firefox, webkit, mobile and destructive.
- `npm run build`: clean typecheck and build.
- Evidence package downloaded and inspected: 10 members, signed manifest,
  `key_verification.json` reporting ML-DSA-65 with a passing round trip.
- Audit chain: 80 entries, chain valid, 100% coverage.

New regression tests worth naming, because each encodes a bug class rather than
a single instance:

- `test_cors_allows_every_verb_the_api_serves` — enumerates the verbs the route
  modules serve and fails if CORS omits one. A future `PATCH` route fails here
  instead of in a browser.
- `test_every_runtime_import_ships_in_the_image` — enumerates third-party
  imports across the package and reads the extras straight out of
  `Dockerfile.api`. Catches the next dependency that lives only in `dev`.
- `test_unset_state_dir_falls_back_to_home_not_cwd` — parametrised over all five
  state directories, so the `Path('')` trap cannot come back a fourth time.

---

## Still outstanding

- **The fixes are committed but not deployed.** B1, B2, B3, B4, B5, B6 and B8
  are server-side; B7 and the presentational fixes need a frontend build. Until
  a deploy runs, the live app still has all nine.
- **No e2e specs for the five newer pages** (Compliance, AML, Detection, Rules,
  Integrations). The matrix covers assessment, audit, scanner, navigation and
  the API-key gate only.
- **Test data left on the deployment**: AML graph entities `probe-*` and
  `live-*`, a `Northwind Hosting` vendor with a contract expiring 2027-06-30,
  and change-log entries. `DELETE /aml/graph` clears the first; the others are
  reachable from the Compliance page.
- **The API key used for this session is in the conversation transcript** and
  should be rotated.
- `pqcrypto` remains a required dependency that nothing imports.
