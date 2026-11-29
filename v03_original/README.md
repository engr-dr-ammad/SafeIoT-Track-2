# CryptoClaim v0.3 — independent review artifact

**Status:** development/review candidate, not a submission or security certification. All work is local to the research sandbox; no public repo or upstream integration is claimed.

## Reproduce
Linux x86-64, Python 3.9+ (tested 3.13.5), GCC, binutils (`nm`), gcov, OpenSSL 3.x CLI and development headers, Nginx with TLS support, curl with OpenSSL TLS 1.3 support. All services bind loopback and use throwaway certificates. Only run the supplied trusted fixtures. Do not preload the monitor into arbitrary or production applications. No Python dependencies beyond the standard library for experiments.

```sh
./pipeline_harness/cryptoclaim/run.sh
```

The script overwrites experimental JSON files; preserve the supplied archive before rerunning. Certificate validity times, temp paths, random HMAC labels, hashes of builds, and timing vary. Counts should reproduce for compatible versions. `results/stress_first_attempt_summary.json` preserves the first attempt (nested library calls caused spurious unsupported warnings); the final monitor uses a thread-local guard for internal initialization, not for concurrency support. Generated fixtures are development data, not held-out or independently labelled. The monitor is single-threaded, does not cover all calls, and is not safe to deploy as a general-purpose monitor.

## Result map
- `run.py`, `src/workload.c`: 16 OpenSSL CLI TLS attempts, 32 CBOM variants; 8 GCM fixtures.
- `run_presence.py`: compiled-symbol evidence and executed call-site coverage; not proof of effective algorithm use or compiler-independent inventory completeness.
- `deployment.py`: Nginx 1.26.3, five deployment profiles, 40 probes (two clients), 10 certificate failure controls, 40 correlated mutations. curl and openssl share OpenSSL 3.5.5; agreement is not independent cryptographic implementation validation. Configuration is an oracle, not an automatically extracted baseline. TLS rejection under these conditions is not proof of absence.
- `stress.py`, `src/stress.c`, `src/monitor.c`: 60 generated workloads, 1,200 completed operations, 229 repeated key–nonce events, four unsupported-path controls, actual ciphertext/tag digest equality, seven paired timing samples (includes process creation and output logging). Supported paths only: explicit `EVP_EncryptInit_ex2`, AES-128-GCM, 96-bit IV, completed `EVP_EncryptFinal_ex`, single process and thread, trusted fixture. No production keys logged. HMAC tokens are pseudonyms, not attestation; equality leaks pair linkage within a process. Other EVP entry points, context parameter changes, cloning, forks, concurrency, incomplete operations, external providers and hardware may escape coverage. The monitor is not a cryptographic side-channel analysis tool. No repeated token is not proof of safety. Repeated identical inputs are counted as repeated invocations; the experiment does not quantify exploitability or claim every repetition is distinct-input noncompliance.
- `claim_report.py`: scoped CycloneDX TLS parser, normalization of three IANA suite names/IDs, explicit conflicts/unknowns, configuration identity check, seven-set-region helper, nonce report. Not a full schema validator. Does not match arbitrary algorithm properties, OIDs, or references. Runtime and static/coverage experiments are separate; the seven-region helper is tested but not a fully automated cross-artifact matching engine.
- `results/`: all retained outputs and raw logs. `nginx_summary.json`, `stress_summary.json`, `summary.json` summarize measured counts. `all_unit_tests.txt` logs 13 passing tests. `example_report.json` contains a machine-readable result.

## Research claim
A correct cryptographic inventory does not establish secure use. Inventory, deployment negotiation, and runtime behaviour are distinct claims with distinct evidence requirements. We demonstrate feasibility, not state-of-the-art superiority or new cryptographic theory. TLS probes are established; runtime misuse detection is established. The proposed value is conservative reconciliation of claims and scoped evidence for CI workflows. The corpus does not establish generalizable precision/recall; TLS mutations share profiles and nonce workloads are generated from a fixed seed. No independent test set, external dedicated CBOM scanner, Mosquitto, hardware, full CycloneDX validation, or official upstream integration was available. Nginx is a real server relevant to IoT gateway management, not evidence of an actual IoT deployment.

## SafeIoT staging
The numbered directories and harness are a proposed layout, not an upstream-ready contribution. Stage 1: `src/*_truth.json`, `src/tls_profiles.json`, `results/*design.json`, `results/cboms/`. Stage 2: `deployment.py`, `run.py`, `run_presence.py`, fixture preparation in `stress.py`. Stage 3: `src/monitor.c`, `verify.py`, `claim_report.py`. Stage 4: `results/`. The harness executes all stages locally. To contribute upstream, adapt these modules to the official repo's actual conventions. Full Track 2 document and official video template could not be retrieved. Do not submit without checking them and prize eligibility.

## Review package
`paper/main.pdf` is a draft manuscript, `paper/main.tex` editable ACM source; author metadata intentionally not final. `REVIEW.md` is a critical-review request and `PITCH.md` is a proposed pitch script, not the official slide template or a submitted video. `SHA256SUMS` provides local integrity only. MIT is a proposed license for newly created code, pending author approval. No third-party source code redistributed.
