# Seeded errors in the manufacturer BOMs

| BOM | Expected finding | Error |
|---|---|---|
| SBOM | `INCORRECT_VERSION` | mosquitto declared 2.0.18, image ships 2.0.20 |
| SBOM | `PROVENANCE_HASH_MISMATCH` | mosquitto hash is from another build |
| SBOM | `MISSING_COMPONENT` | libc6 omitted |
| SBOM | `LICENSE_MISSING` | onnxruntime has no license |
| SBOM | `LICENSE_MISMATCH` | libmosquitto declared MIT (is EPL-2.0 OR BSD-3-Clause) |
| SBOM | `UNDECLARED_DEPENDENCY` | mosquitto -> libssl3t64 edge omitted |
| SBOM | `NOT_FOUND_IN_IMAGE` | busybox declared but not shipped (copied from an older product SBOM) |
| AIBOM | `UNDECLARED_MODEL` | person_detector model not declared |
| AIBOM | `INCONSISTENT_RUNTIME` | sensor_anomaly (ONNX) declared to run on TensorFlow Lite |
| AIBOM | `MISSING_MODEL_METADATA` | sensor_anomaly lacks datasets and use cases |
| CBOM | `CERT_UNDECLARED` | OTA signing certificate not declared |
| CBOM | `CERT_CLAIM_MISMATCH` | server certificate validity overstated |
| CBOM | `CBOM_UNDECLARED` | documentation-derived CBOM omits AES-256-CBC (session-ticket protection): only live evidence reveals it |
