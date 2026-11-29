# CryptoClaim v0.6.4 — Evidence-based verification of Cryptographic Bills of Materials for IoT software

SafeIoT Hackathon 2026, Track 2 (SBOM/CBOM/AI-BOM verification).

**Author:** Ammad Aslam · **Licence:** MIT (see `LICENSE`) · **Paper:** `paper/main.pdf`

## Pitch video

[![CryptoClaim pitch video: click to watch](pitch/thumbnail.jpg)](pitch/CryptoClaim_Pitch_Video.mp4)

**[Watch the pitch video (4:53, MP4)](pitch/CryptoClaim_Pitch_Video.mp4)** ·
slides: [PDF](pitch/CryptoClaim_Pitch_Slides.pdf) / [PowerPoint](pitch/CryptoClaim_Pitch_Slides.pptx),
made with the official SAFE-IoT template.
The presenter is an illustration and the voice is synthetic. The demo slide shows real output
from a live run of `scripts/demo.py`, and recorded results are labelled RECORDED.

CryptoClaim treats every entry in a CycloneDX 1.6 CBOM as a **claim** and checks it against three
independent kinds of evidence:

| Layer | Question | Code |
|---|---|---|
| Presence | Does the application or a library it actually loaded contain it? | `cryptoclaim/inventory.py`, `libinv.c` |
| Enablement | Does the running instance accept it (baseline-controlled probes, verified negotiated value)? | `cryptoclaim/probe.py` |
| Execution + purpose | Is it used successfully, and is its purpose evidenced (call site, RFC 8446 nonce construction, TLS 1.2 record API)? | `monitor/cv_monitor.c` |

`cryptoclaim/engine.py` assigns each claim SUPPORTED / UNDECLARED / CONTRADICTED /
CONFLICTING / UNVERIFIED, plus EXPLAINED / UNATTRIBUTED for undeclared uses (attribute status
reported separately) for the CBOM's scope, and
never treats missing evidence as absence. Supported CycloneDX subset: `docs/CBOM_SUBSET.md`.

## Setup

Tested on Ubuntu 24.04 (x86-64) with OpenSSL 3.0.13 and Python 3.12/3.13.

```bash
sudo apt-get install -y build-essential git libssl-dev openssl python3 python3-pip
# optional, for the external-baseline and release experiments:
sudo apt-get install -y bsdextrautils bind9-host libcjson-dev
git clone https://github.com/engr-dr-ammad/SafeIoT-Track-2.git && cd SafeIoT-Track-2
python3 -m pip install -r requirements.txt     # add --break-system-packages on Debian/Ubuntu system Python
bash scripts/fetch_build_mosquitto.sh          # Eclipse Mosquitto v2.0.20 into .work/mosquitto
```

Everything runs on loopback with synthetic keys and certificates generated at run time.

## Usage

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

Pinned inputs:
- Mosquitto v2.0.20, v2.0.23 and v2.1.4 (git tags);
- testssl.sh at commit `e921d68e5e748cba438dd600b7e9923a1e1bd316` (the fetch script refuses any other commit);
- cyclonedx-python-lib 8.x;
- the policy rule set `cryptoclaim-policy-2026.11.28c`.

Timing-dependent values, such as overhead ratios and TLS-record decryption counts, vary slightly
between runs. Verdicts, probe outcomes and nonce-repetition counts do not. `SHA256SUMS` lists the
checksum of every released file.

**Held-out evaluation.** Development scenarios cannot measure accuracy. `heldout/README.md` and
`heldout/PROTOCOL.md` describe the independent evaluation: scenarios written by someone who has
not read the engine, a fail-closed freeze of code, binaries and OpenSSL configuration, a single
run, and complete reporting. `bash scripts/smoke_heldout.sh` tests that machinery.

## Layout

```
cryptoclaim/      CBOM model + schema validation, inventory, prober, config baselines, engine, policy
monitor/          LD_PRELOAD EVP monitor (C) + log analyser
tests/            32 native monitor tests; 56 engine/parser/analyser/prober tests (development)
experiments/      Mosquitto end-to-end (S1-S9), device nonce control, ticket attribution, testssl.sh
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

## AI Assistance Declaration
Generative AI tools (ChatGPT and Claude) were used to accelerate the research, implementation and
validation process under the author's direction. The author retains full intellectual
responsibility for the research contribution, scientific conclusions and final manuscript.
