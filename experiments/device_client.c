/* Synthetic IoT device: publishes AES-128-GCM encrypted sensor payloads over MQTT/TLS.
 * One process run = one device boot. Nonce strategy chosen by argv[1]:
 *   random             96-bit nonce from RAND_bytes                     (correct)
 *   counter_persisted  64-bit counter persisted to flash before use      (correct)
 *   counter_ram        counter in RAM, restarts at 0 on every boot       (BUG: cross-boot reuse)
 *   fixed              constant nonce                                    (BUG: reuse within a boot)
 * Uses the staged EVP pattern (cipher -> IV length -> key/IV) that v0.3 could not observe.
 * Synthetic device key; never use in production.
 * Usage: device_client <strategy> <port> <cafile> <statefile> <messages> */
#include <mosquitto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char DEVICE_KEY[16] = {0x6b, 0x65, 0x79, 0x2d, 0x64, 0x65, 0x76, 0x69, 0x63, 0x65, 0x2d, 0x30, 0x30, 0x31, 0x21, 0x21};

static int seal(const unsigned char nonce[12], const char *msg, unsigned char *out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, t = 0, ok = c != NULL;
    ok = ok && EVP_EncryptInit_ex2(c, EVP_aes_128_gcm(), NULL, NULL, NULL);
    ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
    ok = ok && EVP_EncryptInit_ex2(c, NULL, DEVICE_KEY, nonce, NULL);
    memcpy(out, nonce, 12);
    ok = ok && EVP_EncryptUpdate(c, out + 12, &l, (const unsigned char *)msg, (int)strlen(msg)); t = l;
    ok = ok && EVP_EncryptFinal_ex(c, out + 12 + t, &l); t += l;
    ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, out + 12 + t);
    EVP_CIPHER_CTX_free(c);
    return ok ? 12 + t + 16 : -1;
}

int main(int argc, char **argv) {
    if (argc != 6) return 2;
    const char *strategy = argv[1]; int port = atoi(argv[2]), n = atoi(argv[5]);
    uint64_t ctr = 0;
    if (!strcmp(strategy, "counter_persisted")) { FILE *f = fopen(argv[4], "r"); if (f) { if (fscanf(f, "%lu", &ctr) != 1) ctr = 0; fclose(f); } }
    mosquitto_lib_init();
    struct mosquitto *m = mosquitto_new("sensor-001", true, NULL);
    if (!m || mosquitto_tls_set(m, argv[3], NULL, NULL, NULL, NULL) != MOSQ_ERR_SUCCESS) return 3;
    if (mosquitto_connect(m, "localhost", port, 30) != MOSQ_ERR_SUCCESS) return 4;
    for (int i = 0; i < n; i++) {
        unsigned char nonce[12] = {0}, out[128]; char msg[64];
        snprintf(msg, sizeof msg, "{\"temp\":%d.%d,\"seq\":%d}", 20 + i % 5, i % 10, i);
        if (!strcmp(strategy, "random")) { if (RAND_bytes(nonce, 12) != 1) return 5; }
        else if (!strcmp(strategy, "counter_persisted")) {
            ctr++; FILE *f = fopen(argv[4], "w"); if (!f) return 6; fprintf(f, "%lu\n", ctr); fclose(f);  /* persist before use */
            for (int b = 0; b < 8; b++) nonce[11 - b] = (unsigned char)(ctr >> (8 * b));
        } else if (!strcmp(strategy, "counter_ram")) { ctr++; for (int b = 0; b < 8; b++) nonce[11 - b] = (unsigned char)(ctr >> (8 * b)); }
        else if (!strcmp(strategy, "fixed")) { memset(nonce, 0x42, 12); }
        else return 2;
        int len = seal(nonce, msg, out); if (len < 0) return 7;
        if (mosquitto_publish(m, NULL, "plant/line1/sensor-001", len, out, 0, false) != MOSQ_ERR_SUCCESS) return 8;
        mosquitto_loop(m, 10, 1);
    }
    for (int i = 0; i < 5; i++) mosquitto_loop(m, 10, 1);
    mosquitto_disconnect(m); mosquitto_destroy(m); mosquitto_lib_cleanup();
    return 0;
}
