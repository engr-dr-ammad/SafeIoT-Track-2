# What each verdict means (for scenario authors)

You do **not** need to read any CryptoClaim source code to write labels. This page defines the
verdicts from the outside. Use it to say what the correct answer is for your scenario, based on
what you know the broker and its configuration will actually do.

If the correct answer is genuinely uncertain, write the label you believe is correct. Note your
reasoning in `description`; do not leave the asset out.

## Two things decide every verdict

**1. Whether the asset is declared.** Does your hand-written CBOM list it?

**2. The CBOM's scope** (`cbom_scope`):

- **`deployment`**: the CBOM describes what *this running broker, with this configuration*
  enables and uses. An asset that is compiled in but switched off by configuration does not
  count as used.
- **`product`**: the CBOM describes what the *software* contains or can use, whatever the
  configuration. An asset that is merely switched off is still part of the product.

## Verdicts for assets your CBOM declares

| Verdict | It is correct when… | Example (deployment scope) |
|---|---|---|
| `SUPPORTED` | The claim is true: the asset is enabled or used (deployment), or present or used (product). | CBOM lists TLS 1.2; the broker accepts TLS 1.2. |
| `CONTRADICTED` | The claim is false, and this can be demonstrated: the deployment refuses it, or it is provably absent. | CBOM lists TLS 1.2, but `tls_version tlsv1.3` (or a system policy) makes the broker refuse it. |
| `CONFLICTING` | There is genuine evidence both for and against the claim. | Rare; label it only if you constructed such a case deliberately. |
| `UNVERIFIED` | The claim cannot be checked either way from the outside with this setup. | A PSK suite (needs credentials the verifier does not have); a signature scheme the server can never be asked to use. |

## Verdicts for assets your CBOM does **not** declare

| Verdict | It is correct when… | Example |
|---|---|---|
| `UNDECLARED` | The asset is enabled or used, and nothing in the CBOM accounts for it. This is the "the CBOM is incomplete" finding. | CBOM lists only TLS 1.2, but the broker also accepts TLS 1.3. |
| `EXPLAINED` | The asset is used, but only as a direct consequence of something the CBOM declares and that is enabled. Reported, but not counted as an omission. | CBOM declares the suite `…_AES_128_GCM_SHA256`, and AES-128-GCM is used for TLS records. |
| `UNATTRIBUTED` | The asset is used, a declared claim *could* explain it, but it is not evident whether that is really why it is used. Needs manual review. | An algorithm that both a declared suite and some other internal mechanism could be using. |
| `NOT_CLAIMED` | The library merely *could* do it; it is neither enabled nor used by this deployment. Informational only. | A cipher the OpenSSL library supports but the broker never negotiates or uses. |

## Attribute labels

Attribute labels cover parameters inside a declared asset, such as `iterations` on
`kdf:PBKDF2-HMAC-SHA512`, or a key size. Each takes one of four values:

- **`verified`**: the declared value matches what is actually used.
- **`mismatch`**: a different value is actually used.
- **`unverified`**: the actual value cannot be observed.
- **`conflicting`**: different values are observed.

## Invalid CBOM documents

Set `expect_cbom_invalid: true` if you supply a `cbom.json` that is deliberately not a valid
CycloneDX 1.6 CBOM. That covers malformed JSON, a wrong version, or a schema violation. Such a
scenario is scored only on whether the document is rejected; its labels are not scored.

## Practical hints

- Label every asset you have an opinion on, including assets the CBOM leaves out that you know
  the broker enables. Those are your `UNDECLARED` labels.
- Configuration you can control: `tls_version`, `ciphers`, `ciphers_tls1.3`, an OpenSSL system
  policy (`openssl_conf`), and the password file format (`password`).
- A good benchmark includes some scenarios where you expect the tool to be **wrong**, or to
  abstain (`UNVERIFIED` / `UNATTRIBUTED`).
