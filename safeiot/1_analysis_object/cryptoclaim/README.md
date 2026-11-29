# CryptoClaim — Stage 1: Analysis object

**What is analysed:** a CBOM (CycloneDX 1.6) together with the IoT software it describes, in its
deployed configuration. The reference object is **Eclipse Mosquitto 2.0.20** (MQTT broker) linked
against the system OpenSSL 3.x, run under nine listener configurations (`scenarios.json`): TLS
version/cipher settings, an OpenSSL system policy, legacy and PBKDF2 password files, and a
session-ticket attribution control. A synthetic MQTT device client (`device_client.c`) is the
object for AEAD nonce-reuse checks across reboots.

Mosquitto is not checked in (large, separately licensed). `fetch_build_mosquitto.sh` clones tag
v2.0.20 from GitHub and builds it; the harness calls it automatically.
