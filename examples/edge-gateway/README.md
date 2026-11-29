# Example: edge-gateway (unified SBOM / CBOM / AI-BOM verification)

A Debian-based MQTT edge gateway firmware image, built reproducibly from real components:
Eclipse Mosquitto 2.0.20 (source build), the distribution's OpenSSL 3.0.13 and C library with
their package records, ONNX Runtime 1.29.0, two ONNX models, broker certificates and a legacy
OTA signing certificate. The image is packed the way many gateways ship: a 64-byte vendor header
followed by a SquashFS file system.

```bash
export MOSQUITTO_SRC=$PWD/.work/mosquitto          # from scripts/fetch_build_mosquitto.sh
python3 examples/edge-gateway/build_image.py      # -> build/firmware.bin, firmware.tar.gz, ground_truth.json
python3 examples/edge-gateway/make_boms.py        # -> correct/ and manufacturer/ BOMs (schema-validated)
python3 -m bomcheck verify --image examples/edge-gateway/build/firmware.bin \
  --sbom examples/edge-gateway/manufacturer/sbom.json --cbom examples/edge-gateway/manufacturer/cbom.json \
  --aibom examples/edge-gateway/manufacturer/aibom.json --live-scenario examples/edge-gateway/live_scenario.json \
  --device edge-gateway --now 2026-11-30T00:00:00+00:00 --out out/edge-gateway
```

- `correct/`: BOMs that describe the image accurately. bomcheck reports no declaration errors,
  only the device's real problems.
- `manufacturer/`: the same BOMs with 13 realistic mistakes, listed in
  `manufacturer/SEEDED_ERRORS.md`. All 13 are found; 12 by static analysis, and one
  (AES-256-CBC session-ticket protection) only by the live CryptoClaim run.
- `report.example.md`: the report produced by the command above.

Device-level problems, known by construction: Mosquitto 2.0.20 is affected by fixes shipped in
2.0.21; the OTA certificate is expired, self-signed, RSA-1024 and SHA-1; an unencrypted broker
private key ships in the image. The seven OpenSSL CVEs that match 3.0.13 by version are all
listed as backported in the image's package changelog, and are reported as such, not as
vulnerabilities.
