# Extending CryptoClaim / bomcheck

Rules live in data files. Adding a device, a BOM format, a rule or a test case seldom needs code.

## Add a new IoT device or image
1. Put the firmware image anywhere. Supported containers: directory, tar(.gz/.xz/.bz2), zip,
   cpio (newc), SquashFS, and raw images that embed one of these after a vendor header (found by
   magic-number carving in `bomcheck/extract.py`).
2. Run `python3 -m bomcheck verify --image fw.bin --sbom s.json --cbom c.json --aibom a.json --out out/`.
3. If the device runs a TLS service you can start locally, add `--live-scenario scenario.json`
   (format: `examples/edge-gateway/live_scenario.json`) to run the CryptoClaim live verifier.
   For a remote service, add `--endpoint host:port` for certificate checks.
4. For a reproducible example, copy `examples/edge-gateway/` (image builder, BOM writer, ground truth).

## Teach bomcheck a new component (binary classifier)
Add an entry to `bomcheck/rules/components.json`:
```json
{"name": "dropbear", "purl": "pkg:generic/dropbear", "file_regex": "(^|/)dropbear$",
 "strings_all": ["Dropbear SSH"], "version_regex": "^(20\\d\\d\\.\\d+)$",
 "license_files": ["usr/share/licenses/dropbear/LICENSE"]}
```
`file_regex` selects files, `strings_all` must all occur in the binary, and `version_regex` must
match exactly one string (several candidates leave the version unverified). `version_from:
"filename"` reads it from a named group in `file_regex`. `kind: "ai-runtime"` marks AI runtimes.

## Add a vulnerability advisory
Append to `bomcheck/rules/advisories.json`: `id`, `component` (names or source-package names),
`introduced`, `fixed` (upstream versions, `introduced <= v < fixed`), `severity`, `summary`, `source`
(a URL). If the image's package changelog lists the id, the finding becomes
`PATCHED_BY_DISTRIBUTOR` instead of `VULNERABLE_COMPONENT`.

## Add a license signature
Append `[text fragment, SPDX id]` to `bomcheck/rules/licenses.json`. Unknown texts stay unverified.

## Change AI-BOM requirements or model formats
`bomcheck/rules/aibom_required.json`: `required` (dotted CycloneDX 1.6 paths every
`machine-learning-model` must have) and `format_runtime` (model format → runtimes able to run
it). New model formats need a magic-number check in `evidence.model_kind`.

## Add a BOM format
All checks read CycloneDX 1.6 through `bomcheck/cdx.py` (components, licenses, hashes,
dependencies). For SPDX or another format, write a converter to the same dictionaries, or a
reader exposing the same functions. The CBOM live verifier's supported subset is in
`docs/CBOM_SUBSET.md`.

## Add a verification rule
Add a finding code to `bomcheck/findings.py` (`TAXONOMY`: code → Track 2 class, BOM), emit it
with `F(...)` from the relevant module, and add a seeded-defect operator in
`experiments/bom_eval.py::mutations` with its expected code.

## Add test cases
- Unit tests: `tests/test_bomcheck.py` (self-contained fixtures).
- Seeded defects: an operator in `experiments/bom_eval.py`.
- Independent evaluation: a scenario folder under `heldout/scenarios/` (see `heldout/README.md`
  and `heldout/VERDICTS.md`).
