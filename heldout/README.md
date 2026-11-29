# Held-out evaluation kit

The S1–S9 scenarios in `experiments/` are **development data**: the tool was changed after
looking at their results (see `DEVLOG.md`). They cannot measure accuracy. This kit produces
evidence that can.

## Rules (what makes it held-out)

1. **Who writes it:** someone who has *not* read `cryptoclaim/engine.py` or
   `cryptoclaim/config_baseline.py`, ideally a colleague. Scenarios and labels are written
   without the AI tools that assisted development.
2. **What they write, before any run:** for each scenario, a Mosquitto configuration, a
   hand-written CBOM (the "manufacturer claim"), and the verdict they expect for each asset.
3. **Freeze:** `python3 heldout/freeze.py` records scenarios, implementation, harness, packages,
   Mosquitto build, OpenSSL libraries/providers/config and policy. Commit `heldout/FROZEN.json`
   *before* running. `run_heldout.py` refuses to run if any of these changed.
4. **Report everything:** raw agreement, every disagreement, and the adjudication of each
   disagreement (tool wrong / label wrong / genuinely ambiguous) with the raw evidence line
   that decides it. Never edit labels after the run; record adjudications separately.
5. **No tool changes during evaluation.** If a defect is found, fix it in a later version and
   report held-out numbers for the frozen version.

## Writing a scenario

Copy `TEMPLATE/` to `heldout/scenarios/<name>/` and edit `scenario.json`:

| field | meaning |
|---|---|
| `mosquitto_conf` | listener options, e.g. `{"tls_version": "tlsv1.2", "ciphers": "..."}` (certificates and the listener line are added by the harness) |
| `openssl_conf` | optional lines for an OpenSSL `system_default` section, e.g. `"MinProtocol = TLSv1.3\n"` |
| `password` | optional: `"sha512"` (legacy `$6$`) or `"sha512-pbkdf2"` |
| `cbom_scope` | `deployment` or `product` (required; no default) |
| `cbom_assets` | the claim, as asset ids (see below), turned into a CycloneDX 1.6 file; or provide `cbom.json` yourself |
| `cbom_attributes` | optional, e.g. `{"kdf:PBKDF2-HMAC-SHA512": {"iterations": "10000"}}` |
| `labels` | `{asset: expected verdict}` for every asset you have an opinion on |
| `attribute_labels` | `{"asset|attr": verified/mismatch/unverified/conflicting}`, e.g. `{"kdf:PBKDF2-HMAC-SHA512|iterations": "mismatch"}` |
| `expect_cbom_invalid` | optional, default `false`; set `true` (with your own `cbom.json`) if the document should be rejected as invalid. Such scenarios are scored only as document checks, not as reconciliation |

Asset ids: `proto:tls1.2`, `suite:<IANA name>`, `group:x25519`, `sigalg:rsa_pss_rsae_sha256`,
`certkey:RSA-2048`, `certsig:sha256WithRSAEncryption`, `alg:AES-256-GCM`, `alg:SHA-512`,
`kdf:PBKDF2-HMAC-SHA512`, `pwhash:SHA-512-salted`.

Verdicts: `SUPPORTED`, `UNDECLARED`, `CONTRADICTED`, `CONFLICTING`, `UNVERIFIED`, `EXPLAINED`,
`UNATTRIBUTED`, `NOT_CLAIMED`. Their meaning is defined from the outside in **`VERDICTS.md`**. Read that, not
the source code. Procedure and metrics: `PROTOCOL.md`.

Suggested coverage (≥ 15 scenarios): different `tls_version`/`ciphers`/`ciphers_tls1.3`
combinations, at least two OpenSSL system policies, both password formats, CBOMs that are
correct, incomplete, over-claiming, and wrong on attributes. Include scenarios you expect the
tool to get *wrong*.

## Running

```bash
python3 heldout/freeze.py            # once, then commit heldout/FROZEN.json
python3 heldout/run_heldout.py       # verifies the freeze, runs, writes results/heldout/
```
