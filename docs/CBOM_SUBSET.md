# Supported CycloneDX 1.6 CBOM subset (CryptoClaim v0.5)

Documents must be CycloneDX 1.6 JSON and should validate against the official schema
(`cryptoclaim/cbom.py: validate`). Schema validity is necessary, not sufficient: the
constructs below are interpreted; everything else is reported, never silently dropped.

| CycloneDX construct | Interpreted as | Identity checks |
|---|---|---|
| `metadata.properties[cryptoclaim:scope]` = `product` \| `deployment` | claim scope | **required**; missing → scope-dependent verdicts UNVERIFIED |
| `cryptoProperties.assetType=protocol`, `protocolProperties.type=tls`, `version` 1.0–1.3 | `proto:tls1.x` | other types/versions → unsupported |
| `protocolProperties.cipherSuites[].name` (+ `identifiers`) | `suite:<IANA name>` with its protocol | TLS 1.3 suite under 1.2 (or vice versa) → ambiguous; non-`TLS_` name → ambiguous |
| `assetType=algorithm`, no role property | `alg:<name>` (`mode`, `oid` emitted) | name/mode mismatch, wrong OID, unrecognised name → ambiguous |
| `assetType=algorithm`, `primitive=kdf` | `kdf:<name>`; `cryptoclaim:<attr>` properties are attributes (e.g. `iterations`) | name must be `PBKDF2-HMAC-SHA{1,256,512}` |
| algorithm + `cryptoclaim:role` = `tls-group` / `tls-signature-scheme` / `certificate-signature` / `password-hash` | `group:` / `sigalg:` / `certsig:` / `pwhash:` | other roles → unsupported |
| `assetType=related-crypto-material`, `type=public-key`, `oid`, `size` | `certkey:<RSA\|EC>-<bits>` (served certificate key) | unknown OID or no size → unsupported |
| other `assetType` (e.g. `certificate`), `protocolProperties` keys other than type/version/cipherSuites, relationships/dependencies | — | reported as unsupported claims (verdict UNVERIFIED) |

Not interpreted in v0.5: `dependencies`/`provides` relationships between components,
`cryptoFunctions`, `certificateProperties`, `nistQuantumSecurityLevel`, IKEv2/SSH protocol
properties. Asset identities are normalised strings; the mapping is in `cryptoclaim/cbom.py`.
