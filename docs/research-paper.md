# ComplyChain: A Merkle Tree-Based Post-Quantum Audit Architecture for Regulatory Compliance and Blockchain Anchoring

**Version 3 — December 2026**
Rana Ehtasham Ali
Supersedes Version 2 (16 August 2025), DOI 10.5281/zenodo.16730154
Reference implementation: https://github.com/RanaEhtashamAli/comply-chain

## Abstract

This paper proposes a generalizable system design for implementing cryptographically
robust compliance architectures aligned with GLBA §314.4. We explore the convergence of
post-quantum cryptography (PQC), tamper-evident audit logging, and machine
learning-driven threat analysis to meet evolving regulatory demands in finance. A
reference architecture is defined and implemented via the ComplyChain toolkit, with
extensions for blockchain-based verification. Performance benchmarks confirm
feasibility on commodity hardware, while proposed blockchain integration enables
decentralized trust for audit trails.

This third version corrects an incorrect standards citation carried by earlier
versions, reports a verification defect found in the reference implementation together
with its remedy, and replaces the performance evaluation after profiling showed two of
its figures to be artifacts of measurement rather than properties of the algorithms.

**Keywords**: Compliance architecture, post-quantum cryptography, blockchain, GLBA
§314.4, audit trail, Merkle tree, ML-DSA, regulatory technology

## Changes in Version 3

| Section | Change |
|---|---|
| References | Dilithium3 was cited as NIST FIPS 203. FIPS 203 is ML-KEM, a key encapsulation mechanism. ML-DSA is **FIPS 204**. Corrected throughout |
| 4.4 (new) | A verification defect in the reference implementation, and its correction |
| 5 | Performance table replaced. The previously reported 87 ms signature cost was a measurement artifact; the Merkle figure described a since-replaced algorithm |
| 4 | "pyogs" corrected to liboqs-python; capabilities updated to the current release |

Version 2 remains permanently available at its own DOI. This version supersedes it
rather than replacing it.

## 1. Introduction

As regulators introduce stricter standards for protecting consumer financial data,
institutions must adopt frameworks capable of enforcing robust controls without
sacrificing agility or long-term cryptographic durability. The GLBA Safeguards Rule,
and similar mandates, define high-level technical requirements but leave implementation
details open.

Simultaneously, advances in quantum computing introduce significant risks to traditional
public-key infrastructures. RSA and ECC algorithms, the de facto standards in current
systems, are vulnerable to quantum attacks. With post-quantum cryptographic algorithms
now formally standardized — ML-KEM in FIPS 203, ML-DSA in FIPS 204, and SLH-DSA in
FIPS 205, all finalized in August 2024 — compliance systems must evolve accordingly.
NIST IR 8547 sets out deprecation of RSA and ECC by 2030 and prohibition by 2035,
making this a dated obligation rather than a speculative concern.

This paper examines the design of post-quantum secure compliance architectures,
emphasizing modularity, auditability, and threat response. We use the open-source
ComplyChain toolkit as a case study implementation to illustrate the broader design.
Furthermore, this work bridges post-quantum security and blockchain-based auditing,
positioning Merkle trees as foundational to distributed ledger verification.

## 2. Secure Compliance System Design Principles

A compliance system for financial or regulated environments should be designed around
the following pillars:

- **Regulatory alignment**: Translatable mappings from rules (e.g., GLBA §314.4(c)) to
  technical enforcement (e.g., encryption-at-rest)
- **Cryptographic resilience**: Use of quantum-safe algorithms with fallback mechanisms
- **Audit integrity**: Tamper-evident logging with verifiable proof of event history,
  extendable to blockchain anchoring for decentralized verification
- **Threat responsiveness**: Use of statistical models or rule-based detection to flag
  anomalies
- **Deployment flexibility**: CLI-based execution and containerized reproducibility

Each design pillar must be independently testable, modular, and formally documented.
Section 4.4 argues that *independently testable* carries more weight than it may appear
to: a verification routine that is not itself adversarially tested can report integrity
it has not established.

## 3. Reference Architecture

We present a reference architecture abstracted from the ComplyChain implementation. The
architecture includes the following components:

- **Key Management Engine**: Generates, stores, and rotates post-quantum key pairs
- **Signature Service**: Signs and verifies documents and events using ML-DSA-65, with
  RSA-4096 fallback
- **Threat Analysis Module**: Applies unsupervised anomaly detection over event streams
- **Audit Engine**: Builds verifiable Merkle trees over signed events
- **Blockchain Adapter**: Publishes Merkle roots to permissioned ledgers (e.g.,
  Hyperledger)
- **Report Generator**: Produces compliance summaries in PDF and JSON with blockchain
  transaction identifiers

All modules are deployed via CLI or Docker and interact via environment variables or
stdin/stdout, promoting composability.

## 4. Implementation: ComplyChain Toolkit

ComplyChain operationalizes the reference design in Python, using liboqs-python
bindings for ML-DSA-65 and auxiliary libraries including scikit-learn, reportlab, and
cryptography. Notable implementations include:

- CFFI-based memory zeroization using libsodium, via PyNaCl's `sodium_memzero`, with a
  `ctypes.memset` fallback where PyNaCl is absent
- Incremental Merkle tree construction with cached interior levels
- CLI wrapper using Typer with subcommands for scanning, signing, verifying, and
  reporting
- Dockerized build with precompiled liboqs

### 4.1 Cryptographic Layer

- ML-DSA-65 (FIPS 204) is used for primary signature generation; fallback to RSA-4096
  is explicitly controlled via environment variables. The post-quantum backend requires
  the liboqs C library, which cannot be supplied by a Python wheel alone; where it is
  absent the toolkit falls back to RSA-4096 and reports the effective algorithm rather
  than the requested one.
- Symmetric encryption employs AES-GCM with keys derived from scrypt for secure
  credential storage.

### 4.2 ML-Based Threat Detection

- Isolation Forest model trained on synthetic financial events, extended in the current
  release to an ensemble with Local Outlier Factor and Z-score scoring
- Feature set includes entropy scores, time intervals, FinCEN flag indicators
- Detection thresholds are dynamically tuned using the 95th percentile method
- Page-Hinkley drift detection monitors the model for distributional change

### 4.3 Audit Construction

- Events hashed and placed into a binary Merkle tree using SHA-256
- Final root hash stored and embedded in compliance reports
- Verification CLI allows independent validation of historical audit data

### 4.4 Verification Correctness: A Defect and Its Correction

This section is new in Version 3 and reports a defect in the reference implementation
that was present when Version 2 was published.

The architecture in Section 3 is sound: hashing events into a Merkle tree and chaining
entry hashes detects modification of any recorded event. The implementation did not
realize it. The verification routine computed the expected chain hash for each entry
and then discarded it, taking the previous hash from the entry's own stored `hash`
field, and read the Merkle root from the entry rather than recomputing it from the
payloads. Verification therefore checked the audit record's internal self-consistency
rather than its correspondence to the events it claimed to attest.

The consequence is that editing any recorded event went undetected. In a direct
reproduction, altering a stored transaction amount from 100 to 9,999,999 and re-running
verification returned a successful result with no findings reported. The appendix of
Version 2 presented verification output reading `Status: VALID` as evidence that the
audit chain was verifiable; that output could not have distinguished a valid chain from
a tampered one.

The correction rebuilds the Merkle root from the stored event payloads and recomputes
each expected chain hash, comparing both against what the record asserts. A new
`content_tampered` field reports entries whose payload no longer matches the chain.
Detection cascades by construction: because the Merkle root is cumulative, modifying
the first of three entries marks all three, since the root recorded at each subsequent
entry no longer matches the recomputed one.

Two observations generalize beyond this implementation.

First, a verification routine is the one component of an audit system that cannot be
validated by testing it against well-formed input. Every test in the original suite
passed, because every test presented an unmodified chain, and the defective routine
accepted unmodified chains correctly. Only adversarial input — a deliberately corrupted
record, with an assertion that verification fails — exercises the property the routine
exists to provide. We recommend that any claim of tamper-evidence be accompanied by
tests that modify each field the verifier is said to protect.

Second, the guarantee should be stated precisely. The corrected implementation detects
modification by a party who does not control the audit store. It does not yet verify
entry signatures during chain replay, so an adversary with write access to the audit
directory and access to the signing key can recompute a consistent chain. This is the
gap that blockchain anchoring in Section 4.5 is intended to close, by placing the root
beyond the reach of any single party — which is the substantive argument for anchoring,
independent of its novelty.

### 4.5 Blockchain Integration (Proposed)

Merkle roots are published to permissioned blockchains via a dedicated adapter module:

- Root hashes submitted as blockchain transactions
- Transaction identifiers embedded in compliance reports
- On-chain verification via smart contracts

This remains a proposed extension and is not evaluated below.

## 5. Performance Evaluation

Measured on an Intel Core Ultra 7 155H, 62 GB RAM, Ubuntu 24.04, with liboqs available.
Figures are medians over repeated trials of the operation in isolation, excluding
process startup and key loading.

| Component | Operation | Median |
|---|---|---|
| Signature | ML-DSA-65 sign | 0.10 ms |
| Signature | ML-DSA-65 verify | 0.05 ms |
| Signature | ML-DSA-65 keygen | 0.05 ms |
| Signature | RSA-4096 sign | 4.6 ms |
| Signature | RSA-4096 verify | 0.12 ms |
| ML Scoring | Ensemble transaction scan | 0.11 ms |
| Merkle Root | 10,000 records, incremental | 113 ms |
| Blockchain Anchor | Ethereum testnet | Not evaluated |

### 5.1 Corrections to the Version 2 Figures

Version 2 reported 87 ms for a Dilithium3 signature and 3.2 s for a Merkle root over
10,000 records. Both have been withdrawn, for different reasons.

The 87 ms figure was a measurement artifact. ML-DSA-65 signing is a sub-millisecond
operation; the reported figure was roughly 800 times the true cost and is consistent
with having timed a whole CLI invocation, including interpreter startup and key
loading, rather than the signing operation. The error was conservative — it understated
performance — but it was not a measurement of what it claimed to measure.

The 3.2 s Merkle figure was accurate for the algorithm then implemented, which
maintained a flat list of leaves and rebuilt every interior level on each append: O(n)
work per append and O(n²) to construct a chain. The current implementation caches
interior levels and appends incrementally, producing bit-identical roots — verified
across 500 successive prefixes — at 113 ms for the same 10,000 records.

Profiling for this revision surfaced a third defect, in the RSA fallback path.
`sign()` parsed the PEM-encoded private key on every invocation, at roughly 310 ms for
a 4096-bit key, against a signing primitive costing 5.4 ms: a 55-fold overhead that was
entirely re-parsing. Caching the parsed key, with invalidation keyed on the key bytes so
that rotation cannot leave a stale key in place, reduces RSA-4096 signing from 297 ms to
4.6 ms. Notably, the 414 ms RSA figure in Version 2 was therefore approximately correct
as a measurement of the implementation, while being a poor description of RSA-4096.

The general observation is that a performance table measuring an implementation and a
performance table measuring an algorithm are different documents, and conflating them
flatters or maligns the algorithm for reasons that belong to the code.

### 5.2 Interpretation

Post-quantum signing and auditing can be performed interactively on commodity hardware,
supporting use in on-premises environments. The margin is considerably wider than
Version 2 suggested: at 0.10 ms per signature, signing is not a meaningful cost in any
realistic compliance workload, and the binding constraint on throughput lies in
I/O and report generation rather than in cryptography.

## 6. Generalization and Use Cases

The proposed architecture supports:

- Financial onboarding with compliance scoring
- Secure forensic audits by third parties
- Cloud or on-premises regulation-aligned deployments
- Consortium blockchain audits for financial institutions
- On-chain verification of SOC 2 and PCI-DSS compliance proofs

Potential adaptations include SOC 2 audits, PCI-DSS logs, and HIPAA EHR tamper logs.
The current release implements control sets for GLBA §314.4, PCI-DSS 4.0, DORA, SOC 2,
and HIPAA.

## 7. Related Work

- Open Quantum Safe Project: Reference implementation of PQC primitives
- MITRE ATT&CK: Framework for expanding detection features
- Google Post-Quantum TLS: Applied cryptography integration
- Existing GRC platforms (RSA Archer, IBM OpenPages): Lack modular crypto or ML
  explainability
- Nakamoto (2008): Bitcoin's Merkle tree architecture
- Hyperledger Fabric (Androulaki et al.): Permissioned DLT framework

## 8. Future Research

- Entry signature verification during audit chain replay, closing the gap identified in
  Section 4.4
- Adversarial ML robustness in financial event anomaly detection
- Formal modeling and verification of Merkle chain correctness (e.g., Coq, TLA+)
- Real-world FinCEN API integration and red teaming tests
- Benchmarking across edge, ARM, and container orchestration platforms
- Zero-knowledge proofs for private on-chain verification
- Consortium blockchain integration (R3 Corda)
- Benchmarking Merkle anchoring on Ethereum and Hyperledger

## 9. Conclusion

This paper presents a research-driven architecture for secure, verifiable, and
PQC-ready compliance systems, demonstrating feasibility through the ComplyChain
implementation. The convergence of machine learning, post-quantum cryptography, and
auditable data structures opens new pathways for reliable compliance automation in the
post-quantum era. Blockchain anchoring extends this architecture for decentralized
trust, positioning ComplyChain at the intersection of regulatory compliance and
distributed ledger technologies.

Version 3 additionally reports that the reference implementation did not, at the time
of Version 2, provide the tamper-evidence the architecture specifies, and that two of
the performance figures measured the implementation where they purported to measure the
algorithms. We report these rather than quietly correcting them because the gap between
a sound architecture and a correct implementation of it is the substantive risk in
deploying compliance tooling, and because a verification routine that has never been
shown a tampered record has not been tested at all.

## Appendix A — CLI Signing Example

```
$ complychain quantum-sign --file example.pdf
Algorithm: ML-DSA-65 (FIPS 204)
Signature: 7fa98126b4d9...f==
```

## Appendix B — Audit Verification, Including Negative Cases

```
$ complychain verify --audit-dir ./audit
Status: VALID    Root: a39d54a87c90ef3...   Entries: 3

$ python -c "..."   # alter entry 0's recorded amount
$ complychain verify --audit-dir ./audit
Status: TAMPERED   content_tampered: [0, 1, 2]
```

The second invocation is the one that establishes the property. Reporting entries 1
and 2 alongside the modified entry 0 is expected: the Merkle root is cumulative, so
every subsequent entry's recorded root also fails to match.

## Appendix C — Blockchain Anchoring Example

```
$ complychain anchor --merkle-root a39d54a87c90ef3... --network ethereum
Transaction ID: 0x4a7e1b7d8c3f9a2...
```

## References

[1] NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA), August 2024
[2] NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM), August 2024
[3] NIST IR 8547: Transition to Post-Quantum Cryptography Standards
[4] Gramm-Leach-Bliley Act, Safeguards Rule, 16 CFR §314.4
[5] Open Quantum Safe Project
[6] OWASP 2024 Top 10
[7] FinCEN APIs
[8] Google Post-Quantum TLS
[9] RSA Archer GRC
[10] IBM OpenPages
[11] MITRE ATT&CK Framework
[12] TLA+: A Formal Specification Language
[13] Nakamoto, S. (2008). Bitcoin: A Peer-to-Peer Electronic Cash System
[14] Androulaki, E. et al. (2018). Hyperledger Fabric: A Distributed OS for Permissioned Blockchains
[15] Zyskind, G. et al. (2015). Decentralizing Privacy: Using Blockchain for Data Protection
