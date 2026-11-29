# Verification report: edge-gateway

Generated 2026-11-29T23:43:24+00:00 by bomcheck. CONFIRMED = demonstrated by device evidence; UNVERIFIED = the claim cannot be checked (never treated as absence); INFO = context.

**Image:** `examples/edge-gateway/build/firmware.bin` — extracted via carved squashfs at offset 64 → squashfs

| BOM | Confirmed | Unverified | Info |
|---|---|---|---|
| SBOM | 8 | 3 | 7 |
| CBOM | 8 | 3 | 0 |
| AIBOM | 3 | 1 | 0 |

| Status | Severity | BOM | Taxonomy class | Subject | Declared | Observed |
|---|---|---|---|---|---|---|
| CONFIRMED | high | AIBOM | inconsistent AI model/runtime dependency (`INCONSISTENT_RUNTIME`) | `sensor_anomaly` | tensorflow-lite | onnx model needs onnxruntime |
| CONFIRMED | high | AIBOM | missing AI model metadata (`UNDECLARED_MODEL`) | `opt/edge-ai/models/person_detector.onnx` |  | onnx model, 8895 bytes, producer edge-gateway-build |
| CONFIRMED | high | CBOM | expired or self-signed certificate (`CERT_EXPIRED`) | `etc/ota/ota_signing.crt` |  | notAfter 2024-01-01 |
| CONFIRMED | high | CBOM | weak key size (`WEAK_KEY`) | `etc/ota/ota_signing.crt` |  | RSA-1024 |
| CONFIRMED | high | CBOM | deprecated cryptographic primitive (`DEPRECATED_PRIMITIVE`) | `etc/ota/ota_signing.crt` |  | sha1 signature |
| CONFIRMED | high | SBOM | unverifiable provenance claim (`PROVENANCE_HASH_MISMATCH`) | `mosquitto` | 9f2c000000000000… | 3856ac819e8c3961… |
| CONFIRMED | high | SBOM | vulnerable component (`VULNERABLE_COMPONENT`) | `mosquitto` |  | 2.0.20 |
| CONFIRMED | medium | AIBOM | missing AI model metadata (`MISSING_MODEL_METADATA`) | `sensor_anomaly` |  | modelCard.modelParameters.datasets, modelCard.considerations.useCases |
| CONFIRMED | medium | CBOM | expired or self-signed certificate (`CERT_SELF_SIGNED`) | `etc/ota/ota_signing.crt` |  | O=Example Devices Ltd,CN=ota-signing |
| CONFIRMED | medium | CBOM | undeclared cryptographic asset (`PRIVATE_KEY_IN_IMAGE`) | `etc/mosquitto/certs/server.key` |  | unencrypted private key |
| CONFIRMED | medium | CBOM | cryptographic claim contradicted (`CERT_CLAIM_MISMATCH`) | `server certificate` | notValidAfter 2030-12-31 | notAfter 2028-11-29 |
| CONFIRMED | medium | CBOM | undeclared cryptographic asset (`CERT_UNDECLARED`) | `etc/ota/ota_signing.crt` |  | O=Example Devices Ltd,CN=ota-signing |
| CONFIRMED | medium | CBOM | undeclared cryptographic asset (`CBOM_UNDECLARED`) | `alg:AES-256-CBC` |  | enabled/executed |
| CONFIRMED | medium | SBOM | incorrect component version (`INCORRECT_VERSION`) | `mosquitto` | 2.0.18 | 2.0.20 |
| CONFIRMED | medium | SBOM | wrong or missing license information (`LICENSE_MISMATCH`) | `libmosquitto` | MIT | EPL-2.0 OR BSD-3-Clause |
| CONFIRMED | medium | SBOM | missing software component (`MISSING_COMPONENT`) | `libc6` |  | 2.39-0ubuntu8.12 |
| CONFIRMED | medium | SBOM | vulnerable component (`VULNERABLE_COMPONENT`) | `mosquitto` |  | 2.0.20 |
| CONFIRMED | low | SBOM | wrong or missing license information (`LICENSE_MISSING`) | `onnxruntime` |  | MIT |
| CONFIRMED | low | SBOM | undeclared dependency (`UNDECLARED_DEPENDENCY`) | `mosquitto -> libssl3t64` |  | mosquitto needs libssl3t64 |
| UNVERIFIED | low | CBOM | undeclared cryptographic asset (`CBOM_UNDECLARED`) | `alg:AES-128-GCM` |  | used, purpose unknown |
| UNVERIFIED | low | CBOM | undeclared cryptographic asset (`CBOM_UNDECLARED`) | `alg:AES-256-GCM` |  | used, purpose unknown |
| UNVERIFIED | low | CBOM | undeclared cryptographic asset (`CBOM_UNDECLARED`) | `alg:ChaCha20-Poly1305` |  | used, purpose unknown |
| UNVERIFIED | low | SBOM | unverifiable provenance claim (`VERSION_UNVERIFIABLE`) | `mosquitto-clients` | 2.0.20 |  |
| UNVERIFIED | low | SBOM | unverifiable provenance claim (`VERSION_UNVERIFIABLE`) | `libmosquitto` | 2.0.20 |  |
| UNVERIFIED | low | SBOM | unverifiable provenance claim (`NOT_FOUND_IN_IMAGE`) | `busybox` | 1.36.1 |  |
| UNVERIFIED | info | AIBOM | unverifiable provenance claim (`UNVERIFIABLE_PROVENANCE`) | `sensor_anomaly` | supplier |  |
| INFO | info | SBOM | vulnerable component (backport evidence) (`PATCHED_BY_DISTRIBUTOR`) | `libssl3t64` |  | 3.0.13-0ubuntu3.16 |
| INFO | info | SBOM | vulnerable component (backport evidence) (`PATCHED_BY_DISTRIBUTOR`) | `libssl3t64` |  | 3.0.13-0ubuntu3.16 |
| INFO | info | SBOM | vulnerable component (backport evidence) (`PATCHED_BY_DISTRIBUTOR`) | `libssl3t64` |  | 3.0.13-0ubuntu3.16 |
| INFO | info | SBOM | vulnerable component (backport evidence) (`PATCHED_BY_DISTRIBUTOR`) | `libssl3t64` |  | 3.0.13-0ubuntu3.16 |
| INFO | info | SBOM | vulnerable component (backport evidence) (`PATCHED_BY_DISTRIBUTOR`) | `libssl3t64` |  | 3.0.13-0ubuntu3.16 |
| INFO | info | SBOM | vulnerable component (backport evidence) (`PATCHED_BY_DISTRIBUTOR`) | `libssl3t64` |  | 3.0.13-0ubuntu3.16 |
| INFO | info | SBOM | vulnerable component (backport evidence) (`PATCHED_BY_DISTRIBUTOR`) | `libssl3t64` |  | 3.0.13-0ubuntu3.16 |
