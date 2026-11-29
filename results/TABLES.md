## Table 1 - Configuration-derived CBOMs vs. evidence (development scenarios)

Counts: undeclared / contradicted / conflicting / unverified / unattributed. EXPLAINED and UNATTRIBUTED are never counted as support.

| Scenario | loaded libs | live | literal | doc-aware | doc-aware residue (non-suite) |
|---|---|---|---|---|---|
| S1_min12_gcm | libcrypto.so.3, libssl.so.3 | 29 | 24 / 0 / 0 / 0 / 0 | 1 / 0 / 0 / 0 / 3 | alg:AES-128-GCM=UNATTRIBUTED; alg:AES-256-CBC=UNDECLARED; alg:AES-256-GCM=UNATTRIBUTED; alg:ChaCha20-Poly1305=UNATTRIBUTED |
| S2_defaults | libcrypto.so.3, libssl.so.3 | 48 | 45 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 37 / 4 | alg:AES-128-GCM=UNATTRIBUTED; alg:AES-256-CBC=UNATTRIBUTED; alg:AES-256-GCM=UNATTRIBUTED; alg:ChaCha20-Poly1305=UNATTRIBUTED; 37 suites/sigalgs UNVERIFIED |
| S3_strict13 | libcrypto.so.3, libssl.so.3 | 19 | 14 / 0 / 0 / 0 / 1 | 1 / 0 / 0 / 3 / 1 | alg:AES-128-GCM=UNATTRIBUTED; alg:AES-256-CBC=UNDECLARED; 3 suites/sigalgs UNVERIFIED |
| S4_legacy11 | libcrypto.so.3, libssl.so.3 | 31 | 25 / 1 / 0 / 0 / 0 | 1 / 1 / 0 / 0 / 3 | alg:AES-128-GCM=UNATTRIBUTED; alg:AES-256-CBC=UNDECLARED; alg:AES-256-GCM=UNATTRIBUTED; alg:ChaCha20-Poly1305=UNATTRIBUTED; proto:tls1.1=CONTRADICTED |
| S5_legacy_suites | libcrypto.so.3, libssl.so.3 | 30 | 24 / 1 / 0 / 0 / 0 | 1 / 0 / 0 / 0 / 3 | alg:AES-128-GCM=UNATTRIBUTED; alg:AES-256-CBC=UNDECLARED; alg:AES-256-GCM=UNATTRIBUTED; alg:ChaCha20-Poly1305=UNATTRIBUTED |
| S6_system_policy | libcrypto.so.3, libssl.so.3 | 15 | 13 / 1 / 0 / 0 / 0 | 1 / 9 / 0 / 60 / 3 | alg:AES-128-GCM=UNATTRIBUTED; alg:AES-256-CBC=UNDECLARED; alg:AES-256-GCM=UNATTRIBUTED; alg:ChaCha20-Poly1305=UNATTRIBUTED; group:ffdhe2048=CONTRADICTED; group:ffdhe3072=CONTRADICTED; group:ffdhe4096=CONTRADICTED; group:ffdhe6144=CONTRADICTED; group:ffdhe8192=CONTRADICTED; group:secp384r1=CONTRADICTED; group:secp521r1=CONTRADICTED; group:x448=CONTRADICTED; proto:tls1.2=CONTRADICTED; 60 suites/sigalgs UNVERIFIED |
| S7_pw_legacy_sha512 | libcrypto.so.3, libssl.so.3 | 21 | 14 / 0 / 0 / 0 / 1 | 1 / 0 / 0 / 3 / 1 | alg:AES-128-GCM=UNATTRIBUTED; alg:AES-256-CBC=UNDECLARED; 3 suites/sigalgs UNVERIFIED |
| S8_pw_default_pbkdf2 | libcrypto.so.3, libssl.so.3 | 20 | 14 / 0 / 0 / 0 / 1 | 1 / 0 / 0 / 3 / 1 | alg:AES-128-GCM=UNATTRIBUTED; alg:AES-256-CBC=UNDECLARED; 3 suites/sigalgs UNVERIFIED |
| S9_min12_gcm_no_tickets | libcrypto.so.3, libssl.so.3 | 28 | 23 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 3 | alg:AES-128-GCM=UNATTRIBUTED; alg:AES-256-GCM=UNATTRIBUTED; alg:ChaCha20-Poly1305=UNATTRIBUTED |

Cross-interface check (openssl s_client vs CPython ssl; both use OpenSSL, so not an independent implementation): 401/401. CBOMs generated: 108, all valid against the CycloneDX 1.6 JSON schema.

## Table 2a - Evidence-layer ablation, doc-aware CBOMs (same claims for every combination)

| Evidence | discrepancies | unattributed | attribute mismatches | supported claims | unverified claims |
|---|---|---|---|---|---|
| I | 0 | 0 | 0 | 0 | 324 |
| E | 10 | 0 | 0 | 208 | 106 |
| B | 33 | 0 | 0 | 1 | 323 |
| I+E | 10 | 0 | 0 | 208 | 106 |
| I+B | 33 | 0 | 0 | 1 | 323 |
| E+B | 17 | 22 | 0 | 208 | 106 |
| I+E+B | 17 | 22 | 0 | 208 | 106 |

Discrepancies lost when one layer is removed (what that layer uniquely adds):

- **inventory**: 0 (none)
- **deployment**: 10 (group=CONTRADICTED x8, proto=CONTRADICTED x2) e.g. S4_legacy11:proto:tls1.1=CONTRADICTED; S6_system_policy:proto:tls1.2=CONTRADICTED
- **behaviour**: 7 (alg=UNDECLARED x7) e.g. S1_min12_gcm:alg:AES-256-CBC=UNDECLARED; S3_strict13:alg:AES-256-CBC=UNDECLARED; S4_legacy11:alg:AES-256-CBC=UNDECLARED; S5_legacy_suites:alg:AES-256-CBC=UNDECLARED; S6_system_policy:alg:AES-256-CBC=UNDECLARED; S7_pw_legacy_sha512:alg:AES-256-CBC=UNDECLARED; S8_pw_default_pbkdf2:alg:AES-256-CBC=UNDE

## Table 2b - Evidence-layer ablation, literal CBOMs (same claims for every combination)

| Evidence | discrepancies | unattributed | attribute mismatches | supported claims | unverified claims |
|---|---|---|---|---|---|
| I | 1 | 0 | 0 | 0 | 41 |
| E | 171 | 0 | 0 | 39 | 1 |
| B | 33 | 0 | 0 | 1 | 41 |
| I+E | 172 | 0 | 0 | 39 | 0 |
| I+B | 34 | 0 | 0 | 1 | 40 |
| E+B | 198 | 3 | 0 | 39 | 1 |
| I+E+B | 199 | 3 | 0 | 39 | 0 |

Discrepancies lost when one layer is removed (what that layer uniquely adds):

- **inventory**: 1 (suite=CONTRADICTED x1)
- **deployment**: 171 (group=UNDECLARED x82, proto=CONTRADICTED x2, proto=UNDECLARED x7, sigalg=UNDECLARED x42, suite=UNDECLARED x38) e.g. S1_min12_gcm:proto:tls1.3=UNDECLARED; S2_defaults:proto:tls1.3=UNDECLARED; S4_legacy11:proto:tls1.1=CONTRADICTED; S4_legacy11:proto:tls1.2=UNDECLARED; S4_legacy11:proto:tls1.3=UNDECLARED; S5_legacy_suites:proto:tls1.3=UNDECLARED; S6_system_policy:proto:tls1.2=CONTRADICTED; S6_system_policy:proto:tls
- **behaviour**: 27 (alg=UNDECLARED x27) e.g. S1_min12_gcm:alg:AES-128-GCM=UNDECLARED; S1_min12_gcm:alg:AES-256-CBC=UNDECLARED; S1_min12_gcm:alg:AES-256-GCM=UNDECLARED; S1_min12_gcm:alg:ChaCha20-Poly1305=UNDECLARED; S2_defaults:alg:AES-128-CBC=UNDECLARED; S2_defaults:alg:AES-128-GCM=UNDECLARED; S2_defaults:alg:AES-256-CBC=UNDECLARED; S2_default

## Table 3 - Mutation correctness test (engine logic; evidence-derived CBOM as reference)

| Operator | correct / applied |
|---|---|
| drop_enabled_suite | 9/9 |
| add_rejected_suite | 9/9 |
| add_suite_absent_from_artifact | 9/9 |
| drop_enabled_protocol | 9/9 |
| add_rejected_protocol | 9/9 |
| drop_enabled_group | 9/9 |
| wrong_certificate_key | 9/9 |
| drop_observed_algorithm | 7/7 |
| add_unobserved_algorithm | 9/9 |
| add_rejected_group | 1/1 |
| wrong_kdf_iterations | 1/1 |
| **total** | **81/81** |

## Table 4 - Session-ticket attribution (predictions fixed before execution)

| Run | TLS | full HS | resumed | AES-256-CBC enc (expected) | dec | distinct keys | cross-context reuse | predictions |
|---|---|---|---|---|---|---|---|---|
| t1.3-n1 | 1.3 | 1 | 0 | 2 (2) | 0 | 1 | True | hold |
| t1.3-n2 | 1.3 | 2 | 0 | 4 (4) | 0 | 1 | True | hold |
| t1.3-n4 | 1.3 | 4 | 0 | 8 (8) | 0 | 1 | True | hold |
| t1.3-resume | 1.3 | 2 | 2 | 6 (8) | 2 | 1 | True | FAILED P1_enc_equals_tickets |
| t1.3-noticket | 1.3 | 2 | 0 | 0 (0) | 0 | 0 | False | hold |
| t1.2-n1 | 1.2 | 1 | 0 | 1 (1) | 0 | 1 | False | hold |
| t1.2-n2 | 1.2 | 2 | 0 | 2 (2) | 0 | 1 | True | hold |
| t1.2-n4 | 1.2 | 4 | 0 | 4 (4) | 0 | 1 | True | hold |
| t1.2-resume | 1.2 | 2 | 2 | 2 (2) | 2 | 1 | True | hold |
| t1.2-noticket | 1.2 | 2 | 0 | 0 (0) | 0 | 0 | False | hold |

## Table 5 - Device-side AEAD nonce control (3 boots x 10 MQTT payloads, staged EVP init)

| Strategy | expected reps | payload uses / reps / status | TLS records (same process) |
|---|---|---|---|
| random | 0 | 30 / 0 / no_repetition_observed | 42 uses, 0 reps |
| counter_persisted | 0 | 30 / 0 / no_repetition_observed | 42 uses, 0 reps |
| counter_ram | 20 | 30 / 20 / repetition_observed | 42 uses, 0 reps |
| fixed | 29 | 30 / 29 / repetition_observed | 42 uses, 0 reps |

v0.3 monitor on counter_ram and fixed: 0 observations (60 CV_UNSUPPORTED_INIT, 30 CV_UNOBSERVED_FINAL each; measured in the v0.4 round).

## Development regression tests

- native monitor (lifecycle, purpose signatures, review counterexamples): 32/32
- engine, CBOM parser, log analyser, prober parsers (incl. 14 review counterexamples, 8 negative-control CBOMs, 16 log negative controls): 56 passed in 0.14s
- held-out machinery smoke test: scripts/smoke_heldout.sh

## Table 6 - Overhead

| Workload | v0.3 | v0.6 |
|---|---|---|
| microbenchmark, 10k AES-128-GCM one-shot ops (us added/op) | 21.11 | 6.56 |
| Mosquitto broker, 3 TLS1.3 clients x 1000 QoS1 publishes (median paired ratio) | n/a (does not observe TLS) | 1.17 (3024 AEAD uses/run) |

## Table 7 - Verification coverage of declared claims (doc-aware CBOMs, S1-S9, all evidence)

| Outcome | claims | share |
|---|---|---|
| SUPPORTED | 208 | 64.2% |
| CONTRADICTED | 10 | 3.1% |
| CONFLICTING | 0 | 0.0% |
| UNVERIFIED | 106 | 32.7% |
| total declared | 324 | 100% |

Outside the declared-claim denominator: 7 UNDECLARED, 22 UNATTRIBUTED.

## Table 8 - External baseline: testssl.sh (e921d68e5e748cba438dd600b7e9923a1e1bd316 2026-11-28) vs CryptoClaim deployment evidence, identical configurations

Agreement on enabled assets (both / testssl.sh only / CryptoClaim only), summed over S1-S9:

| Asset class | both | testssl.sh only | CryptoClaim only |
|---|---|---|---|
| proto | 14 | 0 | 0 |
| suite | 50 | 0 | 0 |
| group | 82 | 0 | 0 |
| sigalg | 42 | 5 (sigalg:rsa_pkcs1_sha224) | 0 |
| certkey | 9 | 0 | 0 |
| certsig | 9 | 0 | 0 |

Session tickets: testssl.sh finding vs CryptoClaim runtime evidence of AES-256-CBC:

| Scenario | testssl.sh TLS_session_ticket | CryptoClaim AES-256-CBC observed |
|---|---|---|
| S1_min12_gcm | valid for 7200 seconds only (<daily) | yes |
| S2_defaults | valid for 7200 seconds only (<daily) | yes |
| S3_strict13 | no -- no lifetime advertised | yes |
| S4_legacy11 | valid for 7200 seconds only (<daily) | yes |
| S5_legacy_suites | valid for 7200 seconds only (<daily) | yes |
| S6_system_policy | no -- no lifetime advertised | yes |
| S7_pw_legacy_sha512 | no -- no lifetime advertised | yes |
| S8_pw_default_pbkdf2 | no -- no lifetime advertised | yes |
| S9_min12_gcm_no_tickets | no -- no lifetime advertised | no |

Mean testssl.sh time per configuration: 23.3 s.

## Table 9 - Continuous assurance across releases and policy (V1 evidence CBOM re-verified unchanged)

| Deployment | Mosquitto | passwords | PBKDF2 iterations observed (predicted) | vs V1 CBOM: discrepancies | iterations attribute | logins ok / wrong pw rejected |
|---|---|---|---|---|---|---|
| V1_2.0.20_fresh | 2.0.20 | fresh | [101] (101) | none | verified | 4 / 1 |
| V2_2.0.23_fresh | 2.0.23 | fresh | [101] (101) | none | verified | 4 / 1 |
| V3_2.1.4_fresh | 2.1.4 | fresh | [20000] (20000) | none | mismatch | 4 / 1 |
| V4_2.1.4_carried | 2.1.4 | carry | [101] (101) | none | verified | 4 / 1 |
| V5_2.1.4_fresh_policy | 2.1.4 | fresh + policy | [20000] (20000) | proto:tls1.2=CONTRADICTED | mismatch | 3 / 1 |
| V6_2.1.4_carried_policy | 2.1.4 | carry + policy | [101] (101) | proto:tls1.2=CONTRADICTED | verified | 3 / 1 |

## Table 10 - Unified BOM verification: seeded defects on the edge-gateway image (one at a time, correct BOMs as base)

| Taxonomy class | applied | detected | side effects |
|---|---|---|---|
| missing software component | 6 | 6 | 0 |
| incorrect component version | 6 | 4 | 0 |
| wrong or missing license | 12 | 12 | 0 |
| undeclared dependency | 9 | 9 | 0 |
| unverifiable provenance claim | 4 | 4 | 0 |
| missing AI model metadata | 20 | 20 | 0 |
| inconsistent AI model/runtime dependency | 3 | 3 | 0 |
| undeclared cryptographic asset | 3 | 3 | 0 |
| cryptographic claim contradicted | 3 | 3 | 0 |
| **total** | 66 | 64 | 0 |

Not detected: wrong_version:mosquitto-clients, wrong_version:libmosquitto (reported as VERSION_UNVERIFIABLE: no version evidence in the binary).  
Declaration findings on the correct BOMs: 0. Device-level ground truth found: True (VULNERABLE_COMPONENT|mosquitto, CERT_EXPIRED|etc/ota/ota_signing.crt, CERT_SELF_SIGNED|etc/ota/ota_signing.crt, WEAK_KEY|etc/ota/ota_signing.crt, DEPRECATED_PRIMITIVE|etc/ota/ota_signing.crt, PRIVATE_KEY_IN_IMAGE|etc/mosquitto/certs/server.key); unexpected: none. Negative controls violated: none.

## Table 11 - Robustness and limitations: correct BOMs against image variants

| Variant | extraction | components with version | new confirmed | new unverified | lost findings |
|---|---|---|---|---|---|
| tarball | extracted | 4 | - | 0 | 0 |
| stripped_binaries | extracted | 4 | PROVENANCE_HASH_MISMATCH:mosquitto | 0 | 0 |
| no_package_db_or_docs | extracted | 2 | - | 6 | 1 |
| proprietary_binary | extracted | 4 | - | 1 | 0 |
| encrypted_image | unverifiable | 0 | - | 0 | 11 |

## Table 12 - Baselines: component identification (Syft 1.18.1) and vulnerability matching

| Component (ground truth version) | Syft | bomcheck |
|---|---|---|
| mosquitto (2.0.20) | not found | 2.0.20 |
| mosquitto-clients (2.0.20) | not found | present, version unverified |
| libmosquitto (2.0.20) | not found | present, version unverified |
| libssl3t64 (3.0.13-0ubuntu3.16) | 3.0.13-0ubuntu3.16 | 3.0.13-0ubuntu3.16 |
| libc6 (2.39-0ubuntu8.12) | 2.39-0ubuntu8.12 | 2.39-0ubuntu8.12 |
| onnxruntime (1.29.0) | 1.29.0 | 1.29.0 |
| AI models (2) | 0 | 2 |
| certificates (3) | 0 | 3 |

Vulnerability matching on the image: version-only matching reports 9 advisories; with distributor-backport evidence 2 remain vulnerable and 7 are patched by the distributor. grype/trivy databases were not reachable from the build environment; advisory snapshot in bomcheck/rules/advisories.json.

## Policy findings (non-info)

- S2_defaults: weak suite:TLS_RSA_WITH_AES_128_CBC_SHA [SP800-52r2] static-RSA key transport: no forward secrecy
- S2_defaults: weak suite:TLS_RSA_WITH_AES_128_CBC_SHA256 [SP800-52r2] static-RSA key transport: no forward secrecy
- S2_defaults: weak suite:TLS_RSA_WITH_AES_128_GCM_SHA256 [SP800-52r2] static-RSA key transport: no forward secrecy
- S2_defaults: weak suite:TLS_RSA_WITH_AES_256_CBC_SHA [SP800-52r2] static-RSA key transport: no forward secrecy
- S2_defaults: weak suite:TLS_RSA_WITH_AES_256_CBC_SHA256 [SP800-52r2] static-RSA key transport: no forward secrecy
- S2_defaults: weak suite:TLS_RSA_WITH_AES_256_GCM_SHA384 [SP800-52r2] static-RSA key transport: no forward secrecy
- S4_legacy11: weak suite:TLS_RSA_WITH_AES_128_CBC_SHA [SP800-52r2] static-RSA key transport: no forward secrecy
- S5_legacy_suites: weak suite:TLS_RSA_WITH_AES_128_CBC_SHA [SP800-52r2] static-RSA key transport: no forward secrecy
- S7_pw_legacy_sha512: weak pwhash:SHA-512-salted [OWASP-PSCS] single salted SHA-512 is not a password-hashing function (no work factor)
- S8_pw_default_pbkdf2: below-recommendation kdf:PBKDF2-HMAC-SHA512 [SP800-132] password verification uses 101 PBKDF2 iterations; SP 800-132 recommends at least 1,000 (storage applications)
- S8_pw_default_pbkdf2: below-recommendation kdf:PBKDF2-HMAC-SHA512 [OWASP-PSCS] 101 < 220,000 iterations for PBKDF2-HMAC-SHA512 password storage
- S8_pw_default_pbkdf2: below-recommendation kdf:PBKDF2-HMAC-SHA512 [OWASP-ASVS-5.0.0] 101 < 210,000 iterations (ASVS 5.0.0 V11.4.2, Appendix C)
