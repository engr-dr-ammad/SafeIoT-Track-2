# CryptoClaim — 5-minute pitch (v0.6.4)

Presenter: Ammad Aslam (sole author). Title slide: "CryptoClaim — Ammad Aslam".

Use the official SafeIoT slide template (title, section, dark/light content, two-column layouts).
One slide per segment; the demo is a screen recording of `python3 scripts/demo.py`. Every result on screen
is labelled either **LIVE** (executed during the recording) or **RECORDED** (stored result of an earlier run).
Every number below is in `results/TABLES.md`. Do not add numbers that are not there.

## 1. The problem — 0:00–0:35 (title slide → dark content)
"A Cryptographic Bill of Materials tells buyers and auditors which cryptography a product uses.
But a CBOM is a claim. For IoT software, what actually runs also depends on configuration,
library defaults, system policy — even on the contents of a password file."
On screen: one line of mosquitto.conf, `tls_version tlsv1.2`, and the question "TLS 1.2 only?"

## 2. The idea — 0:35–1:20 (light content, Figure 1)
"CryptoClaim checks each CBOM claim against three kinds of evidence: what the software and the
libraries it actually loads contain; what the running system accepts, with controlled probes; and
what it actually executes, with the purpose of each operation backed by evidence.
Every claim gets a verdict — supported, undeclared, contradicted, conflicting — or *unverified*
when the evidence does not decide. We never turn missing evidence into an assurance."
Say once: "Others discover cryptography or reconcile repository scans with inventories; our
contribution is reconciling artifact, live deployment and runtime evidence, per claim, with
explicit uncertainty."

## 3. Live demo — 1:20–2:35 (screen recording, part 1 of demo.py — LIVE)
- Broker configured "TLS 1.2, two GCM suites"; the CBOM a careful engineer would write.
- CryptoClaim runs: 187 controlled probes, ~300 monitored encryptions, ~10 seconds.
- Result: 25 claims supported — and one UNDECLARED: AES-256-CBC from libssl, with an unknown
  purpose and one key reused across contexts.
- (RECORDED, Table 4) "A controlled experiment we ran earlier shows this is TLS session-ticket
  protection: exactly two ticket encryptions per full TLS 1.3 handshake, one per full TLS 1.2
  handshake, one decryption per resumption, and none when tickets are off. Not a vulnerability —
  but a key and algorithm the CBOM never mentions."

## 4. Security behaviour — 2:35–3:20 (demo part 2 LIVE, part 3 RECORDED)
- LIVE: device with a nonce counter that resets at boot: 20 repeated key–nonce pairs over three boots;
  the persisted counter: none. (The earlier prototype saw nothing.)
- RECORDED (on-screen label "recorded results, not run live"; from experiments/version_change.py):
  password hashing across releases: "101 PBKDF2 iterations was reported by an audit in 2023;
  Mosquitto 2.1 raised the default to 20,000. CryptoClaim measures both — and shows that a broker
  upgraded with its old password file still verifies with 101. Checking the version number would
  not tell you that."

## 5. Evidence and honesty — 3:20–4:20 (two-column slide)
Left: results (all RECORDED). On overlapping TLS assets, our probing agrees with testssl.sh in all nine
configurations; testssl.sh found one signature scheme outside our candidate list. Ablation: live
probing finds most configuration discrepancies; runtime evidence finds the cryptography nothing
else revealed. 17% broker overhead.
Right: limits. Of 324 declared claims, 64% supported, 3% contradicted, 33% honestly unverified.
All results so far are development data; [held-out result here once available — report it
exactly, including failures].

## 6. Impact — 4:20–4:55 (section slide)
"CryptoClaim drops into the SafeIoT pipeline. After the build, the core experiments run in under
a minute; the full reproduction from a fresh clone, including three Mosquitto release builds and
the testssl.sh comparison, takes about five and a half minutes. Manufacturers can run it on every release; auditors can see the evidence behind every
verdict; buyers can ask for the report alongside the CBOM. We have shown feasibility, not adoption. Trust the CBOM — after you verify it."

## Recording notes
- Record the demo once in a terminal with a large font; cut waiting time, keep real output.
- Keep demo.py's LIVE / RECORDED step headers visible; never present part 3 or Table 4 as live.
- Say "full handshake" whenever you give ticket counts (resumptions add one decryption, not two
  encryptions).
- Do not claim: "newly discovered vulnerability", "no other tool does this", "accuracy" (until the
  held-out evaluation is done).
