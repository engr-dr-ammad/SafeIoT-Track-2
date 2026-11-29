# CryptoClaim — Stage 2: Preprocess

Builds the analysis object and the instrumentation:
- Mosquitto 2.0.20 from source (`fetch_build_mosquitto.sh`)
- the runtime monitor `cv_monitor.so` (LD_PRELOAD interposer for OpenSSL 3.x libcrypto)
- a throwaway test CA and server certificate (RSA-2048, SAN localhost)
- per scenario: `mosquitto.conf`, optional OpenSSL `system_default` policy, optional password file
  created with `mosquitto_passwd`

Consumes: nothing but a fresh checkout, gcc, make, libssl-dev, Python 3.9+.
Produces: binaries under `.work/` (gitignored) and per-scenario configuration in stage 4.
