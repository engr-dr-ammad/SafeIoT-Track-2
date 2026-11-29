# CryptoClaim — Stage 4: Analysis output

One representative run is committed: `example_S1/` — Mosquitto with `tls_version tlsv1.2` and two
GCM suites. It contains the configuration, both configuration-derived CBOMs, the evidence-derived
CBOM, the raw monitor log and `result.json` with per-asset verdicts. `TABLES.md` aggregates all
nine scenarios, the mutation test, the device nonce control and overhead.

Reading S1: the literal CBOM ("TLS 1.2, two suites") misses 22 live assets — Mosquitto's
`tls_version` is a minimum, so TLS 1.3 is enabled too. The documentation-aware CBOM misses one:
an AES-256-CBC key used by libssl across contexts with no record signature; a controlled
experiment attributes it to session-ticket protection (TABLES.md, Table 4).
