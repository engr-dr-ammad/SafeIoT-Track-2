# CryptoClaim v0.7 — Evidence-based verification of SBOM, CBOM and AI-BOM claims for IoT devices

SafeIoT Hackathon 2026, Track 2 (SBOM/CBOM/AI-BOM verification).

**Author:** Ammad Aslam · **Licence:** MIT (see `LICENSE`) · **Paper:** `paper/main.pdf`

## Pitch video

[![CryptoClaim pitch video: click to watch](pitch/thumbnail.jpg)](pitch/CryptoClaim_Pitch_Video.mp4)

**[Watch the pitch video (4:17, MP4)](pitch/CryptoClaim_Pitch_Video.mp4)** ·
slides: [PDF](pitch/CryptoClaim_Pitch_Slides.pdf) / [PowerPoint](pitch/CryptoClaim_Pitch_Slides.pptx),
made with the official SAFE-IoT template.
The presenter is an illustration and the voice is synthetic. The demo slide shows real output
from a live run of `scripts/demo.py`, and recorded results are labelled RECORDED.

CryptoClaim treats every entry of a device's bills of materials as a **claim** and checks it
against evidence extracted from the device itself. It never treats missing evidence as proof
of absence. It has two parts:

| Part | Checks | Evidence | Code |
|---|---|---|---|
| **bomcheck** (unified, static) | SBOM: components, versions, dependencies, licenses, hashes, known vulnerabilities · AI-BOM: models, metadata, runtimes · CBOM: certificates and keys | firmware unpacking (tar, zip, cpio, SquashFS, vendor headers); package records, binary classifiers, ELF dependencies, license texts, model magic numbers, X.509 parsing | `bomcheck/` |
| **CryptoClaim CBOM verifier** (live) | CBOM: which cryptography the running device really enables and executes, and for what purpose | inventory of the loaded libraries, baseline-controlled TLS probes, OpenSSL EVP monitor | `cryptoclaim/`, `monitor/` |

`python3 -m bomcheck verify` runs both and writes one report (JSON + Markdown). Every finding
maps to the Track 2 verification taxonomy (`docs/TAXONOMY.md`) with status CONFIRMED,
UNVERIFIED or INFO, together with the evidence behind it. Example artifacts: an IoT edge-gateway
image with correct and faulty SBOM, CBOM and AI-BOM in `examples/edge-gateway/`.

The live CBOM verifier checks each claim against three independent layers:

| Layer | Question | Code |
|---|---|---|
| Presence | Does the application or a library it actually loaded contain it? | `cryptoclaim/inventory.py`, `libinv.c` |
| Enablement | Does the running instance accept it (baseline-controlled probes, verified negotiated value)? | `cryptoclaim/probe.py` |
| Execution + purpose | Is it used successfully, and is its purpose evidenced (call site, RFC 8446 nonce construction, TLS 1.2 record API)? | `monitor/cv_monitor.c` |

`cryptoclaim/engine.py` assigns each claim SUPPORTED / UNDECLARED / CONTRADICTED / CONFLICTING /
UNVERIFIED, plus EXPLAINED / UNATTRIBUTED for undeclared uses, for the CBOM's scope. Supported
CycloneDX subset: `docs/CBOM_SUBSET.md`.

## Setup

Tested on Ubuntu 24.04 (x86-64) with OpenSSL 3.0.13 and Python 3.12/3.13.

```bash
sudo apt-get install -y build-essential git libssl-dev openssl python3 python3-pip
# optional, for the external-baseline and release experiments:
sudo apt-get install -y bsdextrautils bind9-host libcjson-dev
# for the unified example (edge-gateway image):
sudo apt-get install -y squashfs-tools binutils && python3 -m pip install -r requirements-examples.txt
git clone https://github.com/engr-dr-ammad/SafeIoT-Track-2.git && cd SafeIoT-Track-2
python3 -m pip install -r requirements.txt     # add --break-system-packages on Debian/Ubuntu system Python
bash scripts/fetch_build_mosquitto.sh          # Eclipse Mosquitto v2.0.20 into .work/mosquitto
```

Everything runs on loopback with synthetic keys and certificates generated at run time.

## Usage

**0. Verify a device's SBOM, CBOM and AI-BOM** (unified report):

```bash
python3 -m bomcheck verify --image firmware.bin \
  --sbom sbom.json --cbom cbom.json --aibom aibom.json \
  [--live-scenario scenario.json] [--endpoint host:port --cafile ca.crt] \
  --device my-device --out out/my-device       # -> out/my-device/report.md and report.json
```

A complete worked example, including how to build the image, is in
`examples/edge-gateway/README.md`; its report is in `examples/edge-gateway/report.example.md`.
To add new devices, BOM formats, rules or test cases, see `docs/EXTENDING.md`.

**1. Live demonstration** (about 15 s; the demo shown in the pitch video):

```bash
python3 scripts/demo.py
```

Parts 1 and 2 run live. Part 3 shows the recorded release-upgrade results and is labelled as
recorded. The demo writes to a scratch directory and never changes `results/`.

**2. Verify your own CBOM against a Mosquitto configuration.** Describe the broker configuration
and your CycloneDX 1.6 CBOM in a scenario folder, then run the frozen runner on it:

```bash
mkdir -p mycheck/scenarios/my_broker
cp heldout/TEMPLATE/scenario.json mycheck/scenarios/my_broker/   # edit mosquitto_conf, openssl_conf, password
cp my_cbom.json mycheck/scenarios/my_broker/cbom.json             # or list asset ids in cbom_assets
python3 heldout/freeze.py      --scenarios mycheck/scenarios --out mycheck/FROZEN.json
python3 heldout/run_heldout.py --scenarios mycheck/scenarios --frozen mycheck/FROZEN.json --out mycheck/out
```

The per-claim report is written to `mycheck/out/H_my_broker/heldout_report.json`. It holds the
verdict for each asset, with the probe records, monitor events and inventory entries behind it.
Field meanings: `heldout/README.md`. Verdict meanings: `heldout/VERDICTS.md`. Supported CycloneDX
subset: `docs/CBOM_SUBSET.md`. Leave `labels` empty when you only want the report.

**3. Library use:** `experiments/run_e2e.py::run_scenario` runs the inventory, probing and
monitored workload for one configuration, and `cryptoclaim.engine.reconcile` assigns the verdicts.

## Reproducing the paper

```bash
bash scripts/run_all.sh        # build + all tests + all experiments + tables
cat results/TABLES.md          # every number in the paper, recomputed from raw results
```

| Step | Time on a 4-core VM | Output |
|---|---|---|
| Core run after the build (tests, S1–S9, ablation, mutations, device, ticket experiment, overhead) | ≈ 49 s | `results/e2e`, `results/device`, `results/ticket_attribution.json`, `results/overhead*.json` |
| Expanded reproduction from a fresh clone (also builds Mosquitto 2.0.23 and 2.1.4 and fetches testssl.sh) | ≈ 5.4 min | adds `results/baseline_testssl`, `results/version_change` |
| Unified BOM verification: edge-gateway image, example BOMs, seeded-defect evaluation, Syft baseline | ≈ 15 s after the Mosquitto build | `results/bom_eval/summary.json`, Tables 10–12 |

Pinned inputs:
- Mosquitto v2.0.20, v2.0.23 and v2.1.4 (git tags);
- testssl.sh at commit `e921d68e5e748cba438dd600b7e9923a1e1bd316` (the fetch script refuses any other commit);
- cyclonedx-python-lib 8.x;
- the policy rule set `cryptoclaim-policy-2026.11.28c`;
- Syft 1.18.1 (checksum-verified by `scripts/fetch_syft.sh`) and the advisory snapshot `bomcheck/rules/advisories.json` (2026-11-30).

Rebuilding the edge-gateway image generates new certificate keys, so image-specific hashes change.
`make_boms.py` regenerates matching BOMs, and the evaluation results do not depend on these values.

Timing-dependent values, such as overhead ratios and TLS-record decryption counts, vary slightly
between runs. Verdicts, probe outcomes and nonce-repetition counts do not. `SHA256SUMS` lists the
checksum of every released file.

**Held-out evaluation.** Development scenarios cannot measure accuracy. `heldout/README.md` and
`heldout/PROTOCOL.md` describe the independent evaluation: scenarios written by someone who has
not read the engine, a fail-closed freeze of code, binaries and OpenSSL configuration, a single
run, and complete reporting. `bash scripts/smoke_heldout.sh` tests that machinery.

## Layout

```
bomcheck/         unified SBOM/CBOM/AI-BOM verification: extraction, evidence, rules/, report, CLI
cryptoclaim/      CBOM model + schema validation, inventory, prober, config baselines, engine, policy
monitor/          LD_PRELOAD EVP monitor (C) + log analyser
tests/            32 native monitor tests; 56 engine/parser/analyser/prober tests; 12 bomcheck tests
examples/         edge-gateway image builder, example SBOM/CBOM/AI-BOM (correct + faulty), example report
experiments/      unified BOM evaluation (bom_eval.py), Mosquitto end-to-end (S1-S9), device nonce control, ticket attribution, testssl.sh
                  baseline, release/policy change experiment, overhead, table generation
heldout/          held-out kit: freeze, runner, PROTOCOL.md, VERDICTS.md (scenarios by an independent author)
results/          raw evidence, CBOMs, reports, TABLES.md
paper/            ACM double-column paper (main.tex)
safeiot/          stage READMEs + harness for the SafeIoT pipeline layout
scripts/          build, run-all, export into a fork of the SafeIoT pipeline repo
v03_original/     the earlier v0.3 prototype, unmodified (provenance)
DEVLOG.md         every change made after observing development results
PITCH.md          script of the five-minute pitch video
pitch/            pitch video (MP4), slides (PDF, PPTX) and thumbnail
```

## Integrating into the SafeIoT pipeline

```bash
git clone https://github.com/<you>/safeiot-supply-chain-pipeline.git fork
bash scripts/export_safeiot.sh fork
cd fork && ./pipeline_harness/cryptoclaim/run.sh
```
Tested from a clean clone of the official repository; the harness runs stages 2–4 end to end.

## What the evidence does and does not show

- S1–S9, the device control and the ticket experiment are **development data** (written during
  development; every change made after seeing results is listed in `DEVLOG.md`). The mutation test (81/81) checks engine logic against its own specification.
  None of these is an accuracy measurement — use `heldout/` for that.
- Not observable by the monitor: statically linked OpenSSL, other crypto libraries, calls inside
  libcrypto, TLS 1.2 GCM nonces (generated inside the provider) — reported as *inconclusive*.
- Evidence is collected by a trusted local runner and is not authenticated.
- Static (bomcheck) limits, measured in Table 11:
  - **Encrypted firmware** is reported as unverifiable (entropy check); nothing inside it is claimed.
  - **Proprietary components** without package records, classifiers or SBOM entries are reported
    as `UNIDENTIFIED_BINARY` (unverified): present, but unidentifiable.
  - **Stripped binaries** keep their version strings, but stripping changes file hashes, so
    declared hashes of unstripped builds no longer match.
  - **Incomplete documentation** (no package database or license files) turns versions and
    licenses into unverified findings, never into confirmed absences.
- Vulnerability matching uses a small, sourced advisory snapshot, because online vulnerability
  databases were unreachable from the build environment. "No advisory" never means "not vulnerable".
- AI-BOM training-data and supplier claims cannot be verified from device evidence, so they are
  always listed as unverified.

## AI Assistance Declaration
Generative AI tools (ChatGPT and Claude) were used to accelerate the research, implementation and
validation process under the author's direction. The author retains full intellectual
responsibility for the research contribution, scientific conclusions and final manuscript.
