# CryptoClaim — Pipeline harness

**CryptoClaim** checks whether a Cryptographic Bill of Materials is supported by technical evidence
from the IoT software it describes — the artifact, its running deployment, and its runtime
behaviour — and reports what is confirmed, contradicted, undeclared, or unverifiable.

| Stage | What happens |
|---|---|
| [1 — Analysis object](../../1_analysis_object/cryptoclaim/README.md) | Mosquitto 2.0.20 + nine listener configurations + synthetic device |
| [2 — Preprocess](../../2_preprocess/cryptoclaim/README.md) | Build Mosquitto and the monitor; create certificates and per-scenario configs |
| [3 — Security analysis](../../3_security_analysis/cryptoclaim/README.md) | Inventory, deployment and behaviour evidence; reconciliation; policy |
| [4 — Analysis output](../../4_analysis_output/cryptoclaim/README.md) | Per-scenario reports; aggregated tables |

## Prerequisites
Linux, Python 3.9+, gcc, make, git, libssl-dev (OpenSSL 3.x). Network access to GitHub for the
first build. Everything runs on loopback with synthetic keys.

## Running
From the repository root:
```bash
./pipeline_harness/cryptoclaim/run.sh
```
About 1 minute after the Mosquitto build. Results: `3_security_analysis/cryptoclaim/results/`.
