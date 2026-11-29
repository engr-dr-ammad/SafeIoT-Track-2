# CryptoClaim — 5-minute pitch (v0.7, unified SBOM / CBOM / AI-BOM)

Presenter: Ammad Aslam (sole author). Video: `pitch/CryptoClaim_Pitch_Video.mp4` (4:17), slides on the official SAFE-IoT template:
`pitch/CryptoClaim_Pitch_Slides.pptx` / `.pdf`. Slides use acronyms; the narration says every acronym in full.
Results on screen are labelled LIVE (real output of `scripts/demo_bom.py`) or RECORDED (stored results, Tables 1–12).

## 1. CryptoClaim  (title)

Hi, I'm Ammad Aslam. This is CryptoClaim, my entry for Track 2 of the Safe Internet of Things Hackathon. It checks whether a device's bills of materials tell the truth.

## 2. A BOM is a claim  (section)

A Software Bill of Materials lists components, a Cryptographic Bill of Materials lists cryptography, and an Artificial Intelligence Bill of Materials lists models. Buyers, auditors and regulators rely on them. But each one is a claim, and almost nobody checks it against the device.

## 3. Why verify all three BOMs together  (dark)

Errors in one bill hide problems in another. A library missing from the Software Bill of Materials hides its vulnerabilities. An undeclared certificate hides an expired trust anchor. An undocumented model escapes artificial intelligence compliance review. And which cryptography runs depends on configuration, so the live device matters too.

## 4. One framework, one taxonomy  (figure)

CryptoClaim treats every entry as a claim. It unpacks the firmware image and identifies components, dependencies, licenses, certificates, keys, artificial intelligence models and their runtimes. A live stage observes which cryptography the running device really enables and executes. Every finding maps to the Track 2 taxonomy and is either confirmed by evidence, or unverified. Missing evidence is never turned into an assurance.

## 5. An IoT edge gateway  (section)

Here is an edge gateway image built from real components: the Mosquitto broker, OpenSSL, and the Open Neural Network Exchange runtime with two artificial intelligence models. Its manufacturer bills of materials contain thirteen realistic mistakes.

## 6. Live: SBOM, CBOM and AI-BOM in one run  (terminal)

One command checks all three bills against the image and the running broker, in under four seconds. It reports every one of the thirteen mistakes.

## 7. What the manufacturer's BOMs got wrong  (two)

In the software and artificial intelligence bills: the wrong Mosquitto version and hash, a missing C library, wrong licenses, an omitted dependency, an undocumented person-detection model, and an Open Neural Network Exchange model declared to run on TensorFlow Lite. In the cryptographic bill: an expired, self-signed, 1024-bit over-the-air update certificate signed with Secure Hash Algorithm 1, a private key shipped in the image, and an Advanced Encryption Standard key in Cipher Block Chaining mode that only the live stage reveals. It protects session tickets.

## 8. Evaluation  (two)

In our evaluation, CryptoClaim detected 64 of 66 seeded defects with no false positives; the other two were honestly reported as unverifiable versions. Compared with Syft, it identified the three source-built components Syft missed, plus the models and certificates. Evidence of the distributor's security backports removed seven false vulnerability alarms. On the live side, configuration-derived Cryptographic Bills of Materials were wrong in seven to nine of nine broker configurations, and an upgraded broker with old password records still used 101 hashing iterations.

## 9. Honest about limits  (two)

When evidence is missing, findings become unverified, never false confirmations. An encrypted image yields no confirmed finding, and a proprietary binary is flagged as unidentified. All of this is development data, not an accuracy measurement; an independent held-out evaluation is the next step.

## 10. Why unified BOM verification matters  (dark)

One report across all three bills, with the evidence behind every finding, improves supply-chain transparency, security assurance and compliance. Manufacturers can check every release in the Safe Internet of Things pipeline, and auditors, regulators and buyers can treat unverified entries as review items rather than assurances. We have shown feasibility, not adoption.

## 11. Trust the BOM — after you verify it.  (title)

Trust the bill of materials, after you verify it. Thank you.

## Recording notes
- Do not claim: "newly discovered vulnerability", "no other tool does this", "accuracy" (until the held-out evaluation is done).
- When held-out results exist, replace the last line of slide 9 with them, unchanged.
