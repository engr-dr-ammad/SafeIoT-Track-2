# CryptoClaim — Stage 3: Security analysis

Reconciles a CBOM's claims against three independent kinds of evidence and reports, per asset,
which evidence supports or contradicts it — and what remains unverified.

| Layer | Question | Implementation |
|---|---|---|
| Presence | Does the application, or a library the running process loaded, contain it? | `inventory.py` + `libinv.c`: ELF imports/strings/constants; `/proc/<pid>/maps` libraries queried via dlopen (suite table, groups, sigalgs, provider algorithms) |
| Enablement | Does the running instance accept it? | `probe.py`: baseline-controlled one-candidate handshakes, negotiated value verified, rejection only with controls, per-version evidence |
| Execution + purpose | Is it used successfully, and for an evidenced purpose? | `cv_monitor.c`: success-gated EVP events, keyed nonce tokens, per-context purpose signatures (call site, RFC 8446 nonce construction, TLS 1.2 record API), log integrity checks |

`engine.py` assigns SUPPORTED / UNDECLARED / CONTRADICTED / CONFLICTING / UNVERIFIED per claim for
the CBOM's scope, EXPLAINED / UNATTRIBUTED for undeclared uses (attribute status separate) and never treats missing evidence as absence. `cbom.py` builds/parses CycloneDX 1.6 and validates
against the official schema. Policy findings (SP 800-52r2, SP 800-132, OWASP Password Storage Cheat Sheet) are versioned,
cite their source, and never change verdicts.

Consumes: a CBOM + the stage-2 deployment. Produces: per-asset verdict report (JSON).


## Unified SBOM / CBOM / AI-BOM verification (bomcheck)

`python3 -m bomcheck verify --image <firmware> --sbom <sbom.json> --cbom <cbom.json> --aibom <aibom.json> [--live-scenario <scenario.json>]`
unpacks the firmware image, collects component, license, certificate, key, AI-model and runtime evidence, optionally runs the live CBOM verifier, and writes
`report.json` / `report.md` with findings mapped to the Track 2 taxonomy (`docs/TAXONOMY.md`). Worked example: `examples/edge-gateway/`.
