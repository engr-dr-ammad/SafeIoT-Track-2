/* Development test cases for the v0.4 monitor. Synthetic keys only.
 * Usage: cases <case-name>. Prints a SHA-256 digest of all ciphertexts+tags so
 * monitored and unmonitored runs can be compared for transparency. */
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static SHA256_CTX dig;
static pthread_mutex_t dmu = PTHREAD_MUTEX_INITIALIZER;
static unsigned char K[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
static unsigned char K2[32] = {9, 9, 9};
static void ivn(unsigned char *iv, unsigned n) { memset(iv, 0, 16); iv[11] = (unsigned char)n; iv[10] = (unsigned char)(n >> 8); }
#define CK(x) do { if (!(x)) { fprintf(stderr, "FAIL %s:%d\n", __FILE__, __LINE__); _exit(3); } } while (0)

static __thread SHA256_CTX *tdig;
static void absorb(const unsigned char *b, int n) { if (tdig) { SHA256_Update(tdig, b, (size_t)n); return; } pthread_mutex_lock(&dmu); SHA256_Update(&dig, b, (size_t)n); pthread_mutex_unlock(&dmu); }
/* encrypt one 32-byte message on an already-keyed/IV'd context, then get the tag */
static void body(EVP_CIPHER_CTX *c, int aead) {
    unsigned char m[32] = "sensor-reading-0000000000000000", o[64], tag[16]; int l = 0, t = 0;
    CK(EVP_EncryptUpdate(c, o, &l, m, 32)); t = l; CK(EVP_EncryptFinal_ex(c, o + t, &l)); t += l; absorb(o, t);
    if (aead) { CK(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, tag)); absorb(tag, 16); }
}
static void oneshot(const EVP_CIPHER *ci, const unsigned char *k, unsigned n) {
    unsigned char iv[16]; ivn(iv, n); EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    CK(EVP_EncryptInit_ex2(c, ci, k, iv, NULL)); body(c, 1); EVP_CIPHER_CTX_free(c);
}
/* per-thread digests combined in thread order: deterministic result */
static SHA256_CTX tctx[4];
static void *thr(void *arg) { unsigned base = (unsigned)(size_t)arg; SHA256_Init(&tctx[base]); tdig = &tctx[base]; for (unsigned i = 0; i < 100; i++) oneshot(EVP_aes_128_gcm(), K, base * 1000 + i); return NULL; }

int main(int argc, char **argv) {
    if (argc != 2) return 2; const char *c = argv[1]; SHA256_Init(&dig); unsigned char iv[16];
    if (!strcmp(c, "oneshot128")) { for (unsigned i = 0; i < 3; i++) oneshot(EVP_aes_128_gcm(), K, i); }
    else if (!strcmp(c, "oneshot192")) { for (unsigned i = 0; i < 3; i++) oneshot(EVP_aes_192_gcm(), K, i); }
    else if (!strcmp(c, "oneshot256")) { for (unsigned i = 0; i < 3; i++) oneshot(EVP_aes_256_gcm(), K, i); }
    else if (!strcmp(c, "oneshot256_repeat")) { for (unsigned i = 0; i < 3; i++) oneshot(EVP_aes_256_gcm(), K, 7); }
    else if (!strcmp(c, "staged")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1);
        CK(EVP_EncryptInit_ex2(x, EVP_aes_256_gcm(), NULL, NULL, NULL));
        CK(EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL));
        CK(EVP_EncryptInit_ex2(x, NULL, K, iv, NULL)); body(x, 1); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "staged_split")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1);
        CK(EVP_EncryptInit_ex(x, EVP_aes_128_gcm(), NULL, NULL, NULL));
        CK(EVP_EncryptInit_ex(x, NULL, NULL, K, NULL));
        CK(EVP_EncryptInit_ex(x, NULL, NULL, NULL, iv)); body(x, 1); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "reuse_ctx_distinct") || !strcmp(c, "reuse_ctx_same_iv")) {
        int same = !strcmp(c, "reuse_ctx_same_iv"); EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        CK(EVP_EncryptInit_ex(x, EVP_aes_128_gcm(), NULL, K, NULL));
        for (unsigned i = 0; i < 3; i++) { ivn(iv, same ? 5 : i); CK(EVP_EncryptInit_ex(x, NULL, NULL, NULL, iv)); body(x, 1); }
        EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "chacha_repeat")) { for (unsigned i = 0; i < 2; i++) oneshot(EVP_chacha20_poly1305(), K, 3); }
    else if (!strcmp(c, "cipherinit_ex")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1);
        CK(EVP_CipherInit_ex(x, EVP_aes_128_gcm(), NULL, K, iv, 1));
        unsigned char m[16] = {0}, o[32], tag[16]; int l;
        CK(EVP_CipherUpdate(x, o, &l, m, 16)); absorb(o, l); CK(EVP_CipherFinal_ex(x, o, &l));
        CK(EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag)); absorb(tag, 16); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "decrypt_only")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1); unsigned char m[16] = {0}, o[32]; int l;
        CK(EVP_DecryptInit_ex(x, EVP_aes_128_gcm(), NULL, K, iv)); CK(EVP_DecryptUpdate(x, o, &l, m, 16)); absorb(o, l); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "copy_both_used")) {
        EVP_CIPHER_CTX *a = EVP_CIPHER_CTX_new(), *b = EVP_CIPHER_CTX_new(); ivn(iv, 1);
        CK(EVP_EncryptInit_ex2(a, EVP_aes_128_gcm(), K, iv, NULL)); CK(EVP_CIPHER_CTX_copy(b, a));
        body(a, 1); body(b, 1); EVP_CIPHER_CTX_free(a); EVP_CIPHER_CTX_free(b);
    } else if (!strcmp(c, "internal_ivgen")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); unsigned char fixed[4] = {1, 2, 3, 4}, gen[8];
        CK(EVP_EncryptInit_ex(x, EVP_aes_128_gcm(), NULL, K, NULL));
        CK(EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_SET_IV_FIXED, 4, fixed));
        CK(EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_IV_GEN, 8, gen)); body(x, 1); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "cbc")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1);
        CK(EVP_EncryptInit_ex2(x, EVP_aes_128_cbc(), K, iv, NULL)); body(x, 0); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "aad_only")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1); unsigned char aad[8] = "header", o[16], tag[16]; int l;
        CK(EVP_EncryptInit_ex2(x, EVP_aes_128_gcm(), K, iv, NULL)); CK(EVP_EncryptUpdate(x, NULL, &l, aad, 8));
        CK(EVP_EncryptFinal_ex(x, o, &l)); CK(EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag)); absorb(tag, 16); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "legacy_init")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1);
        CK(EVP_EncryptInit(x, EVP_aes_128_gcm(), K, iv)); body(x, 1); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "multichunk")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1); unsigned char m[64] = {0}, o[96], tag[16]; int l, t = 0;
        CK(EVP_EncryptInit_ex2(x, EVP_aes_128_gcm(), K, iv, NULL));
        for (int i = 0; i < 4; i++) { CK(EVP_EncryptUpdate(x, o + t, &l, m + 16 * i, 16)); t += l; }
        CK(EVP_EncryptFinal_ex(x, o + t, &l)); t += l; absorb(o, t); CK(EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag)); absorb(tag, 16); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "restart_fixed_iv")) { oneshot(EVP_aes_128_gcm(), K, 42); } /* run twice */
    else if (!strcmp(c, "ivlen16")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1); iv[15] = 9;
        CK(EVP_EncryptInit_ex2(x, EVP_aes_128_gcm(), NULL, NULL, NULL)); CK(EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, 16, NULL));
        CK(EVP_EncryptInit_ex2(x, NULL, K, iv, NULL)); body(x, 1); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "threads")) {
        pthread_t t[4]; for (size_t i = 0; i < 4; i++) pthread_create(&t[i], NULL, thr, (void *)i); for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
        for (int i = 0; i < 4; i++) { unsigned char td[32]; SHA256_Final(td, &tctx[i]); SHA256_Update(&dig, td, 32); }
    } else if (!strcmp(c, "fork_same_iv")) {
        fflush(stdout); pid_t p = fork(); oneshot(EVP_aes_128_gcm(), K, 77);
        if (p == 0) _exit(0); int st; waitpid(p, &st, 0);
    } else if (!strcmp(c, "set_params_other")) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1); unsigned char fixed[4] = {1, 2, 3, 4};
        CK(EVP_EncryptInit_ex2(x, EVP_aes_128_gcm(), K, NULL, NULL));
        OSSL_PARAM p[2] = {OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED, fixed, 4), OSSL_PARAM_construct_end()};
        CK(EVP_CIPHER_CTX_set_params(x, p)); body(x, 1); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "kdf_zero_iter")) {   /* review counterexample: failed KDF must not be evidence */
        unsigned char o[32]; int rc = PKCS5_PBKDF2_HMAC("pw", 2, (const unsigned char *)"saltsaltsaltsalt", 16, 0, EVP_sha512(), 32, o); absorb((unsigned char *)&rc, sizeof rc);
    } else if (!strcmp(c, "kdf_ok")) {
        unsigned char o[32]; CK(PKCS5_PBKDF2_HMAC("pw", 2, (const unsigned char *)"saltsaltsaltsalt", 16, 101, EVP_sha512(), 32, o)); absorb(o, 32);
    } else if (!strcmp(c, "digest_complete")) {
        unsigned char d[64]; unsigned int l; EVP_MD_CTX *m = EVP_MD_CTX_new(); CK(EVP_DigestInit_ex(m, EVP_sha512(), NULL)); CK(EVP_DigestUpdate(m, "x", 1)); CK(EVP_DigestFinal_ex(m, d, &l)); EVP_MD_CTX_free(m); absorb(d, (int)l);
    } else if (!strcmp(c, "cbc_shared_key")) {   /* one key, several contexts: long-term key signature */
        for (unsigned i = 0; i < 3; i++) { EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, i); CK(EVP_EncryptInit_ex(x, EVP_aes_256_cbc(), NULL, K, iv)); body(x, 0); EVP_CIPHER_CTX_free(x); }
    } else if (!strcmp(c, "tls13_nonce_pattern") || !strcmp(c, "random_ivs_same_ctx")) {   /* RFC 8446 5.3 vs arbitrary IVs */
        int rec = !strcmp(c, "tls13_nonce_pattern"); unsigned char iv0[12] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 11, 12};
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); CK(EVP_CipherInit_ex(x, EVP_aes_256_gcm(), NULL, NULL, NULL, 1));
        CK(EVP_CipherInit_ex(x, NULL, NULL, K, NULL, 1));
        for (unsigned k = 0; k < 4; k++) {
            memcpy(iv, iv0, 12); if (rec) iv[11] ^= (unsigned char)k; else { iv[0] ^= (unsigned char)(k * 37 + 1); iv[11] ^= (unsigned char)(k * 13); }
            CK(EVP_CipherInit_ex(x, NULL, NULL, NULL, iv, 1)); body(x, 1);
        }
        EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "tls12_param")) {   /* libssl sets 'tls-version' on TLS 1.2 record contexts */
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(); ivn(iv, 1); unsigned int v = 0x0303;
        CK(EVP_EncryptInit_ex2(x, EVP_aes_128_gcm(), K, iv, NULL));
        OSSL_PARAM p[2] = {OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_TLS_VERSION, &v), OSSL_PARAM_construct_end()};
        CK(EVP_CIPHER_CTX_set_params(x, p)); body(x, 1); EVP_CIPHER_CTX_free(x);
    } else if (!strcmp(c, "ephemeral_two_ctx")) {   /* review counterexample: temporary key in two contexts */
        unsigned char ek[16]; for (int i = 0; i < 16; i++) ek[i] = (unsigned char)(i * 7 + 3);
        for (unsigned i = 0; i < 2; i++) oneshot(EVP_aes_128_gcm(), ek, 100 + i);
        OPENSSL_cleanse(ek, sizeof ek);
    } else if (!strcmp(c, "different_keys_same_iv")) { oneshot(EVP_aes_128_gcm(), K, 4); oneshot(EVP_aes_128_gcm(), K2, 4); }
    else return 2;
    unsigned char d[32]; SHA256_Final(d, &dig); printf("digest="); for (int i = 0; i < 32; i++) printf("%02x", d[i]); puts(""); return 0;
}
