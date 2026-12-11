# ComplyChain White Paper

**Version 3.2.1 — December 2026**
Rana Ehtasham Ali
PyPI: https://pypi.org/project/complychain/ · GitHub: https://github.com/RanaEhtashamAli/comply-chain
Licence: Apache-2.0

## Executive Summary

ComplyChain is an open-source Python toolkit for financial compliance engineering. It
combines multi-regulation assessment, graph-based anti-money-laundering detection,
FinCEN SAR narrative generation, and post-quantum digital signatures in a single
library that a small institution can install and run without a vendor contract.

The toolkit addresses a specific and dated problem. United States federal policy
requires migration away from RSA and elliptic-curve cryptography on a fixed timetable.
Large banks have cryptographic engineering teams to plan that migration. Community
banks, credit unions, and fintech startups generally do not, and the commercial
compliance vendors serving them have been slow to ship post-quantum support.
ComplyChain exists to make that migration tractable for institutions without a
cryptography budget.

The package is installable from the Python Package Index:

```
pip install complychain
```

Version 3.2.1 comprises roughly 6,200 statements under test, with 1,067 tests at 93%
line coverage. It supports Python 3.9 and later and is released under the Apache License 2.0.

## The Problem: A Federal Deadline Without a Vendor Path

The migration to post-quantum cryptography is not a speculative future concern for US
financial institutions. It is the subject of enacted law and binding executive policy:

- **Quantum Computing Cybersecurity Preparedness Act**, Pub. L. 117-260 (21 December
  2022), directing federal migration to post-quantum cryptography.
- **National Security Memorandum 10** (4 May 2022), setting a target of 2035 for
  migrating vulnerable cryptographic systems.
- **OMB Memorandum M-23-02** (18 November 2022), "Migrating to Post-Quantum
  Cryptography," requiring cryptographic inventories.
- **NIST FIPS 203, 204 and 205**, finalised 13 August 2024, establishing ML-KEM,
  ML-DSA and SLH-DSA as the standardised algorithms.
- **NIST IR 8547**, which sets out deprecation of RSA and ECC by 2030 and prohibition
  by 2035.
- **CISA, NSA and NIST**, "Quantum-Readiness: Migration to Post-Quantum Cryptography"
  (August 2023).
- **G7 Cyber Expert Group** statement on the quantum computing risk to the financial
  sector (September 2024).

The regulatory direction is therefore settled. What is missing is tooling at a price
point that smaller institutions can absorb. Existing compliance platforms tend to be
closed-source, priced for enterprise procurement, slow to adopt new cryptographic
standards, and difficult to integrate with the security tooling an institution already
runs. An institution that wants to inventory its signing operations, begin issuing
post-quantum signatures, and produce evidence of having done so has few options that
do not begin with a sales cycle.

## The Solution: ComplyChain

ComplyChain is built around three pillars.

**Multi-regulation compliance assessment.** A regulation registry implements control
sets for GLBA §314.4, PCI-DSS 4.0, DORA, SOC 2, and HIPAA, with weighted scoring,
gap identification, and PDF reporting. GLBA coverage spans 13 of the 16 subsections of
§314.4: (b), (c)(1) through (c)(8), (d), (e), (f), and (h). Subsections (a), (g) and
(i) — qualified individual designation, periodic programme evaluation, and board
reporting — are organisational obligations outside the scope of a software control and
are not implemented.

**Transaction risk and AML detection.** An ensemble anomaly detector combines Isolation
Forest, Local Outlier Factor, and Z-score scoring. A graph layer detects structuring,
layering, fan-out, and common-beneficiary patterns across transaction networks. A
velocity engine catches activity that is unremarkable per transaction but suspicious
across a time window. Page-Hinkley drift detection monitors the model itself. Flagged
activity feeds a SAR generator that emits FinCEN BSA E-Filing 2.0 XML alongside a
human-readable PDF narrative, and an explainability module that ranks the factors
driving each risk score.

**Cryptographic integrity and evidence.** Digital signatures use ML-DSA-65 where the
post-quantum backend is available, with RSA-4096 otherwise. Compliance activity is
written to a Merkle-chained, append-only audit log with independent verification.
Signing keys rotate automatically under a chain-of-custody manifest, and an evidence
packager produces a signed ZIP archive for auditor review.

## Cryptographic Implementation and Its Limits

ComplyChain implements **ML-DSA-65** as specified in **NIST FIPS 204**, at NIST
security category 3. The implementation is provided by liboqs, the Open Quantum Safe
project's C reference library, through its Python binding.

Three qualifications are stated explicitly, because they matter to anyone evaluating
this toolkit for production use:

**This is not a validated cryptographic module.** ComplyChain implements FIPS 204 as
the standard specifies it. It holds no NIST Cryptographic Module Validation Program
certificate and no FIPS 140-3 validation at any level. Key zeroization and secure
memory handling follow FIPS 140-3 Level 1 practices, but following a practice and
holding a validation are different things, and an institution with a validation
requirement should treat this toolkit as not meeting it.

**Post-quantum signing is opt-in, and the default is RSA.** The liboqs binding is an
optional extra. A plain `pip install complychain` yields RSA-4096 signatures, because
liboqs requires a native library that cannot be installed from a Python wheel alone.
Post-quantum signing requires `pip install complychain[quantum]` together with the
liboqs C library, which the provided `Dockerfile.oqs` builds. The library reports its
effective algorithm at runtime rather than the requested one, so an operator can
confirm which backend is actually in use.

**Falcon and SPHINCS+ are accepted as algorithm names but fall back to ML-DSA-65 or
RSA-4096.** The bundled liboqs build provides ML-DSA-65 only.

## Audit Integrity: What the Chain Does and Does Not Guarantee

Compliance activity is recorded in an append-only log. Each entry is hashed into a
chain, and a Merkle tree is maintained incrementally over the transaction payloads. A
verifier recomputes both the Merkle root and the expected chain hash from the stored
payloads, so an edit to any recorded transaction is detected, as is removal or
reordering of entries.

The accurate description of this property is **tamper-evident**, not tamper-proof. The
log is a local data structure, not a distributed ledger: there is no consensus
mechanism and no independent witness. Entry signatures are not yet verified during
chain verification, which means an adversary with write access to the audit directory
and access to the signing key can recompute a consistent chain. The guarantee
ComplyChain provides today is detection of modification by a party who does not control
the audit store, which is the threat model that matters for accidental corruption,
non-privileged tampering, and demonstrating integrity to an auditor. Signature
verification during chain replay is on the roadmap below.

## Capabilities in 3.2.1

| Capability | Module |
|---|---|
| Multi-regulation assessment (GLBA, PCI-DSS 4.0, DORA, SOC 2, HIPAA) | `complychain.regulations` |
| Post-quantum digital signatures (ML-DSA-65 / FIPS 204) | `complychain.crypto_engine` |
| Ensemble anomaly detection (Isolation Forest, LOF, Z-score) | `complychain.detection` |
| Graph-based AML detection | `complychain.detection.graph` |
| Velocity and structuring detection | `complychain.detection.velocity` |
| Model drift detection (Page-Hinkley) | `complychain.detection.drift` |
| SAR narrative generation (FinCEN BSA E-Filing 2.0 XML and PDF) | `complychain.reporting` |
| Risk explainability with ranked factors | `complychain.reporting` |
| Configurable YAML rule engine with sandboxed evaluation | `complychain.rules` |
| Merkle-chained audit log and independent verification | `complychain.audit_system`, `complychain.verification` |
| Automated key rotation with chain-of-custody manifest | `complychain.key_management` |
| Assessment persistence and trend tracking | `complychain.persistence` |
| Event bus, HTTP webhooks, Slack notification | `complychain.events` |
| SIEM export (CEF, JSON, LEEF, syslog) | `complychain.export.siem` |
| Signed evidence package for auditor review | `complychain.export.evidence` |
| Continuous monitoring scheduler | `complychain.monitoring` |
| REST API with JWT and TOTP multi-factor authentication | `complychain.api` |
| FinCEN and OFAC sanctions screening | `complychain.threat_scanner` |
| Command-line interface, 18 commands | `complychain.cli` |

Operational GLBA controls — vendor management, security training, data inventory, data
disposal, change management — are implemented in `complychain.compliance`.

## Deployment and Integration

ComplyChain runs as a library, a command-line tool, or a REST service. Configuration is
by environment variable or YAML file. Two Docker images are provided: `Dockerfile.api`
for the REST service, and `Dockerfile.oqs` for a build with the liboqs native library
compiled in.

Integration with existing security infrastructure is through SIEM export in CEF, JSON,
LEEF, and syslog formats, an in-process event bus with HTTP webhook and Slack
delivery, and a scheduler for continuous assessment.

## Performance

Measured on commodity hardware with liboqs available, ML-DSA-65:

| Operation | Measured |
|---|---|
| Key generation | 0.8 ms |
| Signature generation | 0.1 ms |

RSA-4096 fallback key generation is substantially slower, on the order of seconds,
which is characteristic of RSA key generation at that modulus size and not specific to
this implementation. Signing and verification under the RSA backend are fast.

No comparison against commercial products is offered here, as no benchmark of those
products has been conducted.

## Standards Alignment

ComplyChain implements or assesses against the following. None of these statements is a
claim of certification, accreditation, or third-party validation.

- **GLBA Safeguards Rule, 16 CFR §314.4** — 13 of 16 subsections assessed
- **NIST FIPS 204** — ML-DSA-65 implemented as specified, via liboqs
- **PCI-DSS 4.0, DORA, SOC 2, HIPAA** — control sets assessed
- **FinCEN BSA E-Filing 2.0** — SAR XML output conforming to the published schema
- **OWASP** key-derivation parameters for Scrypt (N=16384, r=8)
- **FIPS 140-3 Level 1** — zeroization and memory-handling *practices* followed; no
  CMVP validation held

## Target Users

- Community and regional banks
- Credit unions and non-bank financial institutions
- Fintech startups and neobanks
- Compliance automation vendors and managed security service providers
- Researchers and engineers evaluating post-quantum migration paths

## Roadmap

- Signature verification during audit-chain replay
- Falcon and SPHINCS+ via an extended liboqs build
- GLBA §314.4 (a), (g) and (i) workflow support
- Expanded web dashboard
- Additional event-stream connectors
- Independent security review of the cryptographic integration

## Conclusion

The post-quantum migration deadline applies to institutions of every size, but the
engineering capacity to meet it does not. ComplyChain is an attempt to close that gap
with open-source tooling: a compliance and cryptographic toolkit that a small
institution can adopt without a procurement cycle, and that states plainly what it
does, what it does not, and where its guarantees end.

Contributions, security reports, and independent review are welcome at
https://github.com/RanaEhtashamAli/comply-chain.
