# Verification taxonomy and coverage

How each class of the SafeIoT Track 2 taxonomy maps to bomcheck / CryptoClaim findings, what
evidence decides it, and how it was evaluated. Status CONFIRMED means device evidence shows it.
UNVERIFIED means the claim cannot be checked; it is never reported as absence.

| Track 2 class | BOM | Finding code(s) | Evidence | Evaluated by |
|---|---|---|---|---|
| Missing software component | SBOM | `MISSING_COMPONENT`, `UNIDENTIFIED_BINARY` (unverified) | package database, binary classifiers, unowned ELF files | seeded defects (6/6); proprietary-binary variant |
| Incorrect component version | SBOM | `INCORRECT_VERSION`, `VERSION_UNVERIFIABLE` (unverified) | package version, version string in binary, library file name | seeded defects (4/6, 2 abstentions: no version evidence) |
| Undeclared dependency | SBOM | `UNDECLARED_DEPENDENCY` | ELF `DT_NEEDED` resolved to owning components | seeded defects (9/9) |
| Vulnerable component | SBOM | `VULNERABLE_COMPONENT`, `PATCHED_BY_DISTRIBUTOR` (info) | version range in a sourced advisory snapshot + CVEs listed in the distributor changelog | device ground truth (2/2); naive-matching comparison (7 false alarms avoided) |
| Deprecated cryptographic primitive | CBOM | `DEPRECATED_PRIMITIVE` | certificate signature hash; live TLS policy rules (SP 800-52r2) | device ground truth; CryptoClaim policy |
| Weak key size | CBOM | `WEAK_KEY`, `WEAK_PARAMETER`, `CBOM_ATTRIBUTE_MISMATCH` | certificate key; live probe of the served key; PBKDF2 iterations observed at run time | device ground truth; CryptoClaim RQ4/RQ7 |
| Expired or self-signed certificate | CBOM | `CERT_EXPIRED`, `CERT_NOT_YET_VALID`, `CERT_SELF_SIGNED` | certificates in the image and on a live endpoint; signature verified for self-signed | device ground truth; negative controls (CA file, valid leaf) |
| Missing AI model metadata | AI-BOM | `UNDECLARED_MODEL`, `MISSING_MODEL_METADATA` | model files by magic number + hash; required-field rules | seeded defects (20/20) |
| Inconsistent AI model/runtime dependency | AI-BOM | `INCONSISTENT_RUNTIME` | model format vs declared runtime; runtime library and version in the image | seeded defects (3/3) |
| Unverifiable provenance claim | all | `PROVENANCE_HASH_MISMATCH`, `MODEL_HASH_MISMATCH`, `NOT_FOUND_IN_IMAGE`, `MODEL_NOT_FOUND`, `UNVERIFIABLE_PROVENANCE`, `CBOM_UNVERIFIED`, `IMAGE_UNVERIFIABLE` | declared hashes vs files; claims with no device evidence | seeded defects (4/4); stripped and encrypted variants |
| Wrong or missing license information | SBOM | `LICENSE_MISSING`, `LICENSE_MISMATCH` | license texts in the image (`rules/licenses.json`), package copyright files, Python metadata | seeded defects (12/12) |
| *(beyond the list)* Undeclared cryptography in use | CBOM | `CBOM_UNDECLARED`, `CBOM_CONTRADICTED`, `CBOM_CONFLICTING`, `UNSAFE_CRYPTO_USE`, `CERT_UNDECLARED`, `CERT_CLAIM_MISMATCH`, `PRIVATE_KEY_IN_IMAGE` | live probes and EVP monitor (CryptoClaim); certificates and keys in the image | CryptoClaim Tables 1–9; seeded certificate defects (6/6) |

Not covered: encrypted firmware (reported as unverifiable), proprietary formats beyond the
supported containers, statically linked cryptography (live monitor limitation), vulnerability
data beyond the snapshot, and training-data provenance, which device evidence cannot establish.
