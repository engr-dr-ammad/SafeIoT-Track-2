/* Capability inventory of an exact libcrypto/libssl pair (the files a process actually loaded).
 * Usage: libinv <libcrypto path> <libssl path> <groups csv> <sigalgs csv>
 * Run with the target process's environment (OPENSSL_CONF, OPENSSL_MODULES): provider
 * availability depends on it. Prints JSON. Symbols are resolved with dlsym from the given
 * files only, never from whatever libcrypto the helper itself could link. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>

static void *C, *S;
static void *sym(void *h, const char *n) { void *p = dlsym(h, n); if (!p) { fprintf(stderr, "missing %s\n", n); exit(3); } return p; }
#define F(h, ret, name, args) ret(*name) args = (ret(*) args)sym(h, #name)
static int first;
static void item(const char *s) { printf("%s\"%s\"", first ? "" : ",", s); first = 0; }
static void (*p_names)(const void *, void (*)(const char *, void *), void *);
static void name_cb(const char *n, void *a) { (void)a; item(n); }
static void cipher_cb(void *c, void *a) { (void)a; p_names(c, name_cb, NULL); }

int main(int argc, char **argv) {
    if (argc != 5) return 2;
    C = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL); S = dlopen(argv[2], RTLD_NOW | RTLD_GLOBAL);
    if (!C || !S) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 3; }
    F(C, const char *, OpenSSL_version, (int));
    F(C, void, EVP_CIPHER_do_all_provided, (void *, void (*)(void *, void *), void *));
    F(C, void, EVP_MD_do_all_provided, (void *, void (*)(void *, void *), void *));
    F(C, void, EVP_KDF_do_all_provided, (void *, void (*)(void *, void *), void *));
    F(C, int, OPENSSL_sk_num, (const void *));
    F(C, void *, OPENSSL_sk_value, (const void *, int));
    F(S, const void *, TLS_method, (void));
    F(S, void *, SSL_CTX_new, (const void *));
    F(S, void, SSL_CTX_free, (void *));
    F(S, void, SSL_CTX_set_security_level, (void *, int));
    F(S, int, SSL_CTX_set_cipher_list, (void *, const char *));
    F(S, int, SSL_CTX_set_ciphersuites, (void *, const char *));
    F(S, void *, SSL_CTX_get_ciphers, (const void *));
    F(S, const char *, SSL_CIPHER_standard_name, (const void *));
    F(S, long, SSL_CTX_ctrl, (void *, int, long, void *));
    printf("{\"version\":\"%s\",", OpenSSL_version(0));
    p_names = (void (*)(const void *, void (*)(const char *, void *), void *))sym(C, "EVP_CIPHER_names_do_all");
    printf("\"ciphers\":["); first = 1; EVP_CIPHER_do_all_provided(NULL, cipher_cb, NULL); printf("],");
    p_names = (void (*)(const void *, void (*)(const char *, void *), void *))sym(C, "EVP_MD_names_do_all");
    printf("\"digests\":["); first = 1; EVP_MD_do_all_provided(NULL, cipher_cb, NULL); printf("],");
    p_names = (void (*)(const void *, void (*)(const char *, void *), void *))sym(C, "EVP_KDF_names_do_all");
    printf("\"kdfs\":["); first = 1; EVP_KDF_do_all_provided(NULL, cipher_cb, NULL); printf("],");
    void *ctx = SSL_CTX_new(TLS_method());
    SSL_CTX_set_security_level(ctx, 0);
    SSL_CTX_set_cipher_list(ctx, "ALL:COMPLEMENTOFALL");
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256");
    void *sk = SSL_CTX_get_ciphers(ctx);
    printf("\"suites\":["); first = 1;
    for (int i = 0; i < OPENSSL_sk_num(sk); i++) item(SSL_CIPHER_standard_name(OPENSSL_sk_value(sk, i)));
    printf("],\"protocols\":["); first = 1;
    struct { const char *n; int v; } pv[] = {{"proto:tls1", TLS1_VERSION}, {"proto:tls1.1", TLS1_1_VERSION}, {"proto:tls1.2", TLS1_2_VERSION}, {"proto:tls1.3", TLS1_3_VERSION}};
    for (int i = 0; i < 4; i++) {
        void *c2 = SSL_CTX_new(TLS_method());
        if (SSL_CTX_ctrl(c2, SSL_CTRL_SET_MIN_PROTO_VERSION, pv[i].v, NULL) == 1 && SSL_CTX_ctrl(c2, SSL_CTRL_SET_MAX_PROTO_VERSION, pv[i].v, NULL) == 1) item(pv[i].n);
        SSL_CTX_free(c2);
    }
    printf("],\"groups\":["); first = 1;
    char *g = strdup(argv[3]);
    for (char *t = strtok(g, ","); t; t = strtok(NULL, ",")) { void *c2 = SSL_CTX_new(TLS_method()); if (SSL_CTX_ctrl(c2, SSL_CTRL_SET_GROUPS_LIST, 0, t) == 1) item(t); SSL_CTX_free(c2); }
    printf("],\"sigalgs\":["); first = 1;
    char *sa = strdup(argv[4]);
    for (char *t = strtok(sa, ","); t; t = strtok(NULL, ",")) { void *c2 = SSL_CTX_new(TLS_method()); if (SSL_CTX_ctrl(c2, SSL_CTRL_SET_SIGALGS_LIST, 0, t) == 1) item(t); SSL_CTX_free(c2); }
    printf("]}\n");
    SSL_CTX_free(ctx);
    return 0;
}
