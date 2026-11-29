# CryptoClaim v0.4 development log (changes made after observing development results)

These scenarios S1-S9 are DEVELOPMENT data. Every change below was made after looking at
their output, so S1-S9 results cannot be reported as held-out accuracy.

1. monitor: `enc` normalisation. libssl passes enc=2 (`which & SSL3_CC_WRITE`); monitor only
   accepted 0/1, so TLS 1.2 write contexts were untracked. Found on Mosquitto, fixed to
   OpenSSL semantics (-1 unchanged, non-zero encrypt).
2. monitor: default logging made durable (per-line write). Buffered mode lost the child's events
   in `fork_same_iv` (_exit without flush).
3. tests: transparency check skipped for cases with random IV fill (internal_ivgen,
   set_params_other); thread digest made order-independent. Monitor expectations unchanged.
4. e2e: mutation `wrong_certificate_key` is a replacement; the dropped key becoming UNDECLARED is
   the expected consequence, not a side effect.
5. config baseline: `literal` mode no longer filters the cipher string by security level
   (it silently dropped DES-CBC3-SHA, which a human author would declare).
6. engine: declared password scheme implies SHA-512 (asset-id mismatch produced a false UNDECLARED).
7. engine: TLS<=1.2 suites are CONTRADICTED (protocol_disabled) when every carrying protocol
   version was explicitly rejected, instead of UNVERIFIED.
8. config baseline: literal mode keeps cipher names unknown to the linked OpenSSL build (mapped to IANA names where classic, else UNRESOLVED_<name>) instead of dropping them.
9. policy: OWASP PBKDF2-HMAC-SHA512 threshold corrected 210,000 -> 220,000 after checking the live cheat sheet (secondary sources disagreed).

# v0.5 (after ChatGPT's adversarial review of v0.4)
Review claims reproduced independently before changes: 3DES algorithm present in the default
provider although no 3DES TLS suite exists; TLS 1.2 static-RSA handshake completes with x25519
offered (no ephemeral group); all six engine counterexamples; failed PBKDF2 (iter=0, rc=0)
logged as CV_KDF; truncated log (no CV_END) accepted as no_repetition_observed. Not confirmed:
"OWASP ASVS 5.0 specifies 210,000" (only secondary sources found); v0.5 cites only the OWASP
Password Storage Cheat Sheet (220,000, read 2026-11-28).

10. monitor: all evidence success-gated (KDF ok=0/1, digest init/final only on success, AEAD
    CV_USE only after a successful data call, CV_USE_FAILED otherwise, CV_DONE on successful Final).
11. monitor: log integrity - run id, per-process sequence numbers, CV_FORK, write-error counting
    and stderr report; analyser flags missing START/END, gaps, mixed runs, write errors.
12. monitor: EVP_DecryptInit{,_ex,_ex2}, EVP_DecryptUpdate, EVP_DecryptFinal{,_ex} were not
    hooked in v0.4 - decrypt contexts (e.g. ticket decryption on resumption) were invisible.
    Found by the new decrypt_only expectation.
13. monitor: context ids and key fingerprints in CV_ALG/CV_DONE; analyser derives
    long-term keys (one key fingerprint across >= 2 contexts of the same caller).
14. tests: restart cases need a shared CV_RUN_ID (the analyser now rejects mixed run ids).
15. engine (v0.5 design): v0.4 rule 7 (suites CONTRADICTED when their protocol is rejected) withdrawn; such suites are UNVERIFIED with an explicit reason (indirect evidence).
16. monitor: completions aggregated per context (CV_DONE_COUNT, flushed on free/reset/re-key/exit) instead of one line per Final - per-record lines raised broker overhead from 1.10x to 1.36x. Contexts still alive at SIGKILL lose their counts; the missing CV_END flags the log incomplete.

# v0.6 (after ChatGPT's adversarial review of v0.5)
Reproduced before changing code: incomplete-inventory flag ignored (absent instead of unknown);
plugin.so and single libssl CBC classified tls-record; END-counter mismatch accepted; tokens
compared across run ids; OpenSSL 3.5 alert format unrecognised; held-out runner on v0.4 APIs.
Found additionally: malformed token (token=zz) accepted and counted as a repetition.
OWASP ASVS 5.0.0 confirmed from the primary source (Appendix C, 0x92-Appendix-C_Cryptography.md
lines 192/218: PBKDF2-HMAC-SHA-512 iterations >= 210,000; requirement V11.4.2). My v0.5 statement
that it was unverified was wrong; added as a second source.

17. analyser: integrity errors (malformed fields/tokens, END counters vs observed events, mixed
    runs, mid-log sequence gaps, write errors) -> status integrity_failure; coverage warnings
    (missing END, unsupported paths) -> inconclusive. Tokens compared only within one secret domain.
18. monitor: forked children reset inherited counters; per-context CV_CTX record with completions
    and an API-usage purpose signature (tls13-seq-nonce: nonce = static IV XOR seq verified per
    epoch; tls12-record: tls-version parameter or TLS1_AAD ctrl).
19. analysis/engine: "long-term key" removed; cross_context_key_reuse is an observation only.
    Purpose = application (call site in main executable) | tls13-record | tls12-record | unknown.
    Unknown is never explained; new verdict UNATTRIBUTED when it would be explained only if the
    unknown uses were record protection.
20. engine: _presence_lib honours lib_complete[class] is True; positive evidence kept regardless.
21. prober: baseline controls before/after per version; one parameter varied, others pinned;
    rejected_with_controls vs conditionally_rejected; incompatible (certificate key type) and
    not-applicable (RSA-PKCS#1 in TLS 1.3 handshake signatures, RFC 8446 4.2.3); only
    rejected_with_controls is negative evidence. Alert regex accepts 'ssl/tls alert'; parsers accept
    'Negotiated TLS1.3 group' and scheme-named signature types; parser_profile recorded.
    Consequence: v0.5 CONTRADICTED verdicts for RSA-PKCS#1 schemes on TLS 1.3-only listeners were
    wrong (they remain valid in certificate signatures) -> now UNVERIFIED.
22. held-out: run_heldout rebuilt on run_e2e (per-scenario inventory, dict parser, current reconcile, no default scope, attribute labels, skips non-directories); freeze manifest enforces scenarios, implementation, harness, packages, Mosquitto build, OpenSSL libs/providers/config/OPENSSL_CONF, policy; PROTOCOL.md; scripts/smoke_heldout.sh on the development fixture.
23. policy: OWASP ASVS 5.0.0 V11.4.2 / Appendix C (210,000) added as a cited source; Cheat Sheet 220,000 kept as the chosen advisory threshold; policy version 2026.11.28c.

# v0.6.1 (final development release, after ChatGPT's final review of v0.6)
All counterexamples reproduced before fixing: libpayload.so with nonce_i = nonce_0 XOR i was
classified tls13-record; CV_KDF iter=bad raised ValueError; an event after CV_END was accepted;
behaviour_assets turned an integrity_failure summary into KDF evidence; changing the contents of
OPENSSL_CONF (same path) left the manifest digest unchanged; a missing broker produced null hashes.

24. engine: record purposes require libssl provenance (call site resolved to the libssl object the
    process loaded, from the inventory); the same signatures from any other module are recorded as
    observations and the purpose stays unknown. Test: native libpayload.so workload + unit test.
25. engine: behaviour_assets returns no evidence for an integrity_failure summary; inventory and
    deployment evidence are unaffected (run_e2e records behaviour_excluded).
26. analyser: numeric validation of all counter/size fields (CV_KDF iter may be negative for failed
    calls; ok must be 0/1); lifecycle ordering: first event must be CV_START/CV_FORK, no repeated
    START/FORK, no events after CV_END.
27. freeze: fails closed when broker, publisher, password tool, libmosquitto, OpenSSL CLI, Mosquitto
    revision, libssl/libcrypto linkage or Python packages are missing; hashes those binaries, the
    OpenSSL CLI, provider modules, and the CONTENTS of the effective OpenSSL configuration and every
    file it includes.
28. paper: Figure 1 output box lists UNATTRIBUTED; provenance and freeze text updated.

# v0.6.2 (submission preparation; verifier unchanged from v0.6.1)
The verifier (cryptoclaim/, monitor/, run_e2e.py) is byte-identical to v0.6.1. Additions are
evaluation harness, separate experiments and documentation:
29. held-out runner: per-scenario label coverage, unexpected findings outside the labelled set,
    unsupported/ambiguous counts, failed scenarios and CBOM rejections counted, wrong confident
    verdicts separated from abstentions, per-class results; PROTOCOL.md updated.
30. experiment: external baseline with testssl.sh (commit e921d68, 2026-11-28) on identical S1-S9
    configurations; overlapping asset classes compared.
31. experiment: continuous assurance across Mosquitto 2.0.20 / 2.0.23 / 2.1.4, carried-over password
    records and an OpenSSL policy change, with the unchanged verifier; predictions in design.json.
    Context verified: 101 iterations was reported by Trail of Bits for OSTIF (April 2023); Mosquitto
    2.1.3 (2026-11-17) raised the default to 20,000; 2.0.23 still uses 101 (src/password_mosq.h:29).
32. scripts/demo.py for the live demonstration; build scripts for testssl.sh and extra releases.
33. paper: related work (Gadriel declared-inventory reconciliation, OSTIF audit), coverage, external
    baseline, release experiment, practical use; no absolute novelty claims.

# v0.6.3 (final pre-freeze corrections; verifier unchanged from v0.6.1) — development stops here
The ten core verifier files remain byte-identical to v0.6.1. Changes are evaluation procedure,
experiment plumbing and wording only:
34. testssl.sh pinned: scripts/fetch_testssl.sh checks out exactly e921d68e5e748cba438dd600b7e9923a1e1bd316
    and fails otherwise; experiments/testssl_baseline.py refuses another commit unless
    TESTSSL_ALLOW_UNPINNED=1 (results then not comparable to Table 8).
35. held-out runner: every scenario has one status (completed / run_failed / cbom_invalid); failed
    scenarios stay in the denominators. Reported separately: evaluation completion, completed-scenario
    agreement, end-to-end agreement (unscored labels count as not agreed), and invalid CBOM documents
    (rejected as expected via `expect_cbom_invalid`, unexpectedly invalid, expected-invalid-but-accepted).
    An invalid document is never reconciled or mixed into agreement. Smoke test now covers all four
    outcomes (completed 4/4; end-to-end 4/12; completion 2/4; invalid 2).
36. pitch/paper: ticket counts are per FULL handshake (two per full TLS 1.3, one per full TLS 1.2;
    resumption adds one decryption).
37. demo/pitch: every on-screen result labelled LIVE (parts 1-2) or RECORDED (Table 4, part 3 release
    results, shown with the summary file's sha256). demo.py now writes to a scratch directory and
    never overwrites recorded results (it previously rewrote results/device/results.json; restored
    from v0.6.2 — only TLS-record decryption counts differed, which vary with timing; the reported
    payload-nonce results are unaffected). run_device.py accepts CC_DEVICE_OUT for this.
38. timing: core run after the build 49 s (tests 2 s, S1-S9 + device + ticket 30 s, overhead 17 s);
    expanded reproduction from a fresh clone incl. three Mosquitto release builds and pinned
    testssl.sh: 5.4 min. Paper and pitch state both, separately.

# v0.6.4 (evaluation safeguards and authorship; verifier unchanged from v0.6.1) — final
39. held-out runner: no single scenario can terminate the benchmark. New statuses: `scenario_invalid`
    (malformed scenario.json, wrong types or bad labels), `reconcile_failed` (exception during
    reconciliation) and `invalid_expected_but_accepted` (never reconciled; outside every
    reconciliation denominator). Malformed CBOM JSON is an invalid-document outcome. The CBOM parser
    is no longer invoked when schema validation has failed.
40. freeze.py refuses scenario files that are not valid JSON, so every label is countable before the
    run (`--allow-invalid-scenarios` exists only for the smoke test).
41. smoke test covers eight outcomes: completed, run failure, injected reconciliation exception,
    malformed scenario file, expected-invalid CBOM, schema-invalid CBOM (parser not invoked),
    malformed-JSON CBOM, expected-invalid-but-accepted. Result: completed-scenario 4/4, end-to-end
    4/20, completion 2/8.
42. heldout/VERDICTS.md: verdict and attribute semantics defined from the outside, so scenario
    authors never need to read the engine; README points there instead of engine.py.
43. authorship: sole author Ammad Aslam (paper, README, LICENSE, pitch); AI Assistance Declaration
    added to paper and README. Pitch: "manufacturers *can* run it on every release" (feasibility,
    not adoption).

# v0.7 (unified SBOM / CBOM / AI-BOM verification; CBOM verifier unchanged)
Prompted by the detailed Track 2 requirements (unified SBOM, CBOM, AI-BOM framework). The ten
core CryptoClaim verifier files are still byte-identical to v0.6.1; everything new is a separate
package (`bomcheck/`) that calls the verifier.
44. bomcheck: firmware unpacking (dir/tar/zip/cpio/SquashFS, magic-number carving behind vendor
    headers, entropy report for unknown/encrypted images, path-traversal checks); component
    identification (dpkg records, Python metadata, data-driven binary classifiers, ELF DT_NEEDED
    dependency edges, unowned ELF files); license detection (SPDX signatures); advisory matching by
    version range with distributor-backport evidence from package changelogs; certificate and key
    checks (expiry, verified self-signature, weak keys, deprecated hashes; CBOM certificate claims);
    AI model detection (ONNX, TFLite, GGUF, safetensors, PyTorch, Keras) and runtimes; AI-BOM checks
    (undeclared/missing models, hash, required model-card fields, model/runtime consistency);
    unified JSON/Markdown report with the Track 2 taxonomy (docs/TAXONOMY.md); CLI.
45. Live CBOM bridge (bomcheck/cbom_live.py) runs the frozen verifier and maps verdicts and policy
    findings; it records that the live broker is the same binary as the image's (SHA-256).
46. Example: edge-gateway image built from real components (Mosquitto 2.0.20, Ubuntu OpenSSL 3.0.13
    and libc with package records, ONNX Runtime 1.29.0, two ONNX models, certificates incl. an
    expired SHA-1 RSA-1024 OTA certificate); correct and manufacturer BOMs (13 seeded errors).
47. Evaluation (experiments/bom_eval.py, Tables 10-12): 64/66 seeded defects, 0 side effects, 0
    declaration FPs on correct BOMs, all device-level issues found; variants (tarball, stripped,
    no docs, proprietary binary, encrypted); Syft 1.18.1 baseline; version-only vs backport-aware
    vulnerability matching (9 vs 2 + 7 patched). Grype/Trivy databases were unreachable.
48. Found during development and fixed before the evaluation: CryptoClaim marks CBOM certificate
    assets unsupported (now verified by bomcheck.certs, duplicates suppressed); random bytes in an
    encrypted image matched the gzip magic (carving now treats decode errors as no stream); an
    unknown binary would have gone unreported (UNIDENTIFIED_BINARY added); policy findings for
    iterations/nonce reuse were mis-mapped to 'deprecated primitive' (WEAK_PARAMETER,
    UNSAFE_CRYPTO_USE added).
49. Paper restructured for the unified framework (5 pages incl. references and appendix with stand-in
    fonts); pitch rebuilt (11 slides, 4:17, narration without acronyms); docs/EXTENDING.md.
