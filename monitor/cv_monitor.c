/*
 * CryptoClaim v0.6 runtime monitor (LD_PRELOAD interposer for OpenSSL 3.x libcrypto).
 *
 * Evidence is recorded only for operations whose real OpenSSL call SUCCEEDED, and the
 * lifecycle stage is explicit:
 *   CV_USE   first successful data-bearing call of an AEAD encryption epoch (key, nonce):
 *            output under this nonce may have been produced -> basis of nonce-reuse analysis
 *   CV_USE_FAILED  the first data-bearing call of an epoch failed (no nonce consumed)
 *   CV_CTX   one record per context that processed data, written when the context is freed,
 *            reset, re-keyed or at exit: cipher, direction, context id, key fingerprint, calling
 *            module, number of successful Final calls (done) and a purpose signature derived
 *            from how OpenSSL's API was used (never from the caller's identity):
 *              sig=tls13-seq-nonce  >= 2 epochs whose nonces are static_iv XOR sequence number
 *                                   (RFC 8446 5.3), verified arithmetically per epoch
 *              sig=tls12-record     the context received the 'tls-version' cipher parameter or
 *                                   EVP_CTRL_AEAD_TLS1_AAD, used only by TLS record layers
 *              sig=none             no such evidence (purpose unknown)
 *   CV_ALG   first data-bearing call on a context (cipher, direction, ctx id, key fp, caller)
 *   CV_DIGEST / CV_DIGEST_COUNT  successful digest init / successful digest finals
 *   CV_KDF   PBKDF2 call with its result (ok=0|1)
 * Coverage boundaries are logged as CV_UNSUPPORTED / CV_UNTRACKED_USE.
 *
 * Log integrity: every line is "<run> <pid> <seq> <EVENT> ...". Each process writes
 * CV_START and CV_END (forked children write CV_FORK). Sequence numbers are per process
 * and contiguous; the analyser treats gaps, missing START/END and write errors as
 * incomplete evidence. Write failures are counted and reported in CV_END and on stderr.
 *
 * Token derivation (no raw key, nonce or plaintext is ever written):
 *   kfp   = HMAC_s("key"   || len(k) || k)                 key fingerprint
 *   token = HMAC_s("nonce" || len(kfp) || kfp || len(n) || n)
 * s is a per-process random secret, or a shared 32-byte secret (CV_SECRET_FILE) so that
 * tokens are comparable across processes and restarts of one evaluation run.
 *
 * NOT covered: IVs generated inside the provider (TLS 1.2 AES-GCM record layer:
 * EVP_CTRL_GCM_SET_IV_FIXED / IV_GEN / TLS1_AAD) and cipher parameters changed through
 * EVP_CIPHER_CTX_set_params (both reported); statically linked OpenSSL, calls internal to
 * libcrypto, other crypto libraries, hardware/kernel crypto (invisible to LD_PRELOAD).
 *
 * Environment: CV_LOG (path, default stderr), CV_SECRET_FILE, CV_RUN_ID, CV_BUFFERED.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#define TBL 8192
#define MAXIV 16
#define NDIG 64

typedef struct {
    EVP_CIPHER_CTX *ctx;   /* NULL empty, (void*)1 tombstone */
    unsigned long id;      /* monotonically increasing context id (pointers get reused) */
    int enc, aead, have_key, have_iv, consumed, internal_iv, params_mod, alg_logged, ivlen;
    unsigned long done;    /* successful Final calls, reported in CV_CTX when the context ends */
    unsigned char iv0[MAXIV]; unsigned long epoch; int seq_ok, has_iv0, tls12rec;
    char cipher[48], caller[48];
    unsigned char kfp[32], iv[MAXIV];
} st_t;

static st_t tbl[TBL];
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned char secret[32];
static int secret_ok = 0, buffered = 0, logfd = 2;
static char run_id[24] = "norun";
static char obuf[1 << 16];
static size_t olen = 0;
static unsigned long seq = 0, next_id = 1, n_use = 0, n_done = 0, n_ctx = 0, write_errors = 0;
static __thread int depth = 0;
static struct { char name[32]; char mod[48]; unsigned long init, fin; } dig[NDIG];
static void flush_done(st_t *s);

#define REAL(name) static __typeof__(name) *real_##name
REAL(EVP_EncryptInit); REAL(EVP_EncryptInit_ex); REAL(EVP_EncryptInit_ex2);
REAL(EVP_DecryptInit); REAL(EVP_DecryptInit_ex); REAL(EVP_DecryptInit_ex2);
REAL(EVP_CipherInit); REAL(EVP_CipherInit_ex); REAL(EVP_CipherInit_ex2);
REAL(EVP_CIPHER_CTX_ctrl); REAL(EVP_CIPHER_CTX_set_params);
REAL(EVP_EncryptUpdate); REAL(EVP_DecryptUpdate); REAL(EVP_CipherUpdate);
REAL(EVP_EncryptFinal); REAL(EVP_EncryptFinal_ex); REAL(EVP_DecryptFinal); REAL(EVP_DecryptFinal_ex);
REAL(EVP_CipherFinal); REAL(EVP_CipherFinal_ex); REAL(EVP_Cipher);
REAL(EVP_CIPHER_CTX_copy); REAL(EVP_CIPHER_CTX_reset); REAL(EVP_CIPHER_CTX_free);
REAL(EVP_DigestInit_ex); REAL(EVP_DigestInit_ex2); REAL(EVP_DigestFinal_ex); REAL(PKCS5_PBKDF2_HMAC);

static void *must(const char *n) {
    void *p = dlsym(RTLD_NEXT, n);
    if (!p) { dprintf(2, "CV_FATAL missing %s\n", n); abort(); }
    return p;
}
#define LOAD(name) real_##name = (__typeof__(name) *)must(#name)

/* ---------- logging ---------- */
static void flush_locked(void) {
    size_t off = 0;
    while (off < olen) {
        ssize_t w = write(logfd, obuf + off, olen - off);
        if (w < 0) { if (errno == EINTR) continue; write_errors++; break; }
        if (w == 0) { write_errors++; break; }
        off += (size_t)w;
    }
    olen = 0;
}
static void emit_locked(const char *fmt, ...) {
    char line[600];
    int n = snprintf(line, sizeof line, "%s %d %lu ", run_id, (int)getpid(), seq++);
    va_list ap; va_start(ap, fmt);
    n += vsnprintf(line + n, sizeof line - (size_t)n, fmt, ap);
    va_end(ap);
    if (n >= (int)sizeof line - 1) n = (int)sizeof line - 2;
    line[n++] = '\n';
    if (olen + (size_t)n > sizeof obuf) flush_locked();
    memcpy(obuf + olen, line, (size_t)n); olen += (size_t)n;
    if (!buffered) flush_locked();
}
static void atfork_prepare(void) { pthread_mutex_lock(&mu); flush_locked(); }
static void atfork_parent(void) { pthread_mutex_unlock(&mu); }
static void atfork_child(void) {
    olen = 0; seq = 0; n_use = n_done = n_ctx = 0;   /* counters describe this process only */
    for (int i = 0; i < NDIG; i++) dig[i].init = dig[i].fin = 0;
    for (size_t i = 0; i < TBL; i++) if (tbl[i].ctx && tbl[i].ctx != (void *)1) { tbl[i].done = 0; tbl[i].alg_logged = 0; }
    emit_locked("CV_FORK parent=%d", (int)getppid());
    pthread_mutex_unlock(&mu);
}

/* ---------- tokens ---------- */
static void put32(unsigned char *b, size_t *p, size_t v) { b[(*p)++] = (unsigned char)(v >> 24); b[(*p)++] = (unsigned char)(v >> 16); b[(*p)++] = (unsigned char)(v >> 8); b[(*p)++] = (unsigned char)v; }
static int tok(unsigned char out[32], const char *domain, const unsigned char *a, size_t al, const unsigned char *b, size_t bl) {
    unsigned char buf[2 + 16 + 4 + 64 + 4 + 64]; size_t p = 0, dl = strlen(domain);
    if (dl > 16 || al > 64 || bl > 64) return 0;
    buf[p++] = 'C'; buf[p++] = (unsigned char)dl; memcpy(buf + p, domain, dl); p += dl;
    put32(buf, &p, al); if (al) { memcpy(buf + p, a, al); p += al; }
    put32(buf, &p, bl); if (bl) { memcpy(buf + p, b, bl); p += bl; }
    unsigned len = 0;
    depth++; unsigned char *r = HMAC(EVP_sha256(), secret, 32, buf, p, out, &len); depth--;
    OPENSSL_cleanse(buf, sizeof buf);
    return r != NULL && len == 32;
}
static void hex(char *o, const unsigned char *b, int n) { for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }

static void load_secret(void) {
    const char *f = getenv("CV_SECRET_FILE");
    if (f && *f) {
        int fd = open(f, O_RDONLY | O_CLOEXEC);
        if (fd < 0 && errno == ENOENT) {
            unsigned char s[32];
            if (RAND_bytes(s, 32) == 1) {
                int w = open(f, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
                if (w >= 0) { if (write(w, s, 32) != 32) {} close(w); }
                OPENSSL_cleanse(s, 32);
            }
            fd = open(f, O_RDONLY | O_CLOEXEC);
        }
        if (fd >= 0) { secret_ok = read(fd, secret, 32) == 32; close(fd); }
        return;
    }
    secret_ok = RAND_bytes(secret, 32) == 1;
}

__attribute__((constructor)) static void cv_init(void) {
    LOAD(EVP_EncryptInit); LOAD(EVP_EncryptInit_ex); LOAD(EVP_EncryptInit_ex2);
    LOAD(EVP_DecryptInit); LOAD(EVP_DecryptInit_ex); LOAD(EVP_DecryptInit_ex2);
    LOAD(EVP_CipherInit); LOAD(EVP_CipherInit_ex); LOAD(EVP_CipherInit_ex2);
    LOAD(EVP_CIPHER_CTX_ctrl); LOAD(EVP_CIPHER_CTX_set_params);
    LOAD(EVP_EncryptUpdate); LOAD(EVP_DecryptUpdate); LOAD(EVP_CipherUpdate);
    LOAD(EVP_EncryptFinal); LOAD(EVP_EncryptFinal_ex); LOAD(EVP_DecryptFinal); LOAD(EVP_DecryptFinal_ex);
    LOAD(EVP_CipherFinal); LOAD(EVP_CipherFinal_ex); LOAD(EVP_Cipher);
    LOAD(EVP_CIPHER_CTX_copy); LOAD(EVP_CIPHER_CTX_reset); LOAD(EVP_CIPHER_CTX_free);
    LOAD(EVP_DigestInit_ex); LOAD(EVP_DigestInit_ex2); LOAD(EVP_DigestFinal_ex); LOAD(PKCS5_PBKDF2_HMAC);
    buffered = getenv("CV_BUFFERED") != NULL;
    const char *r = getenv("CV_RUN_ID");
    depth++;
    if (r && *r) snprintf(run_id, sizeof run_id, "%.20s", r);
    else { unsigned char b[6]; if (RAND_bytes(b, 6) == 1) hex(run_id, b, 6); }
    const char *lp = getenv("CV_LOG");
    int log_failed = 0;
    if (lp && *lp) { int fd = open(lp, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600); if (fd >= 0) logfd = fd; else log_failed = 1; }
    load_secret();
    depth--;
    if (log_failed) dprintf(2, "CV_WRITE_ERROR cannot open CV_LOG=%s; evidence goes to stderr\n", lp);
    pthread_atfork(atfork_prepare, atfork_parent, atfork_child);
    pthread_mutex_lock(&mu);
    emit_locked("CV_START v0.6 secret=%s openssl=%s", secret_ok ? (getenv("CV_SECRET_FILE") ? "shared" : "process") : "FAILED",
                OpenSSL_version(OPENSSL_VERSION));
    pthread_mutex_unlock(&mu);
}
__attribute__((destructor)) static void cv_fini(void) {
    pthread_mutex_lock(&mu);
    for (int i = 0; i < NDIG && dig[i].name[0]; i++)
        emit_locked("CV_DIGEST_COUNT name=%s caller=%s init_ok=%lu final_ok=%lu", dig[i].name, dig[i].mod, dig[i].init, dig[i].fin);
    for (size_t i = 0; i < TBL; i++) if (tbl[i].ctx && tbl[i].ctx != (void *)1) flush_done(&tbl[i]);
    emit_locked("CV_END uses=%lu done=%lu ctxs=%lu write_errors=%lu", n_use, n_done, n_ctx, write_errors);
    flush_locked();
    if (write_errors) dprintf(2, "CV_WRITE_ERROR %lu failed log writes in pid %d\n", write_errors, (int)getpid());
    pthread_mutex_unlock(&mu);
}

/* ---------- context table ---------- */
static size_t h(const void *p) { uintptr_t x = (uintptr_t)p; x ^= x >> 17; x *= 0x9E3779B97F4A7C15ULL; return (size_t)(x >> 7) % TBL; }
static st_t *find(EVP_CIPHER_CTX *c, int create) {
    size_t i = h(c), tomb = (size_t)-1;
    for (size_t k = 0; k < TBL; k++, i = (i + 1) % TBL) {
        if (tbl[i].ctx == c) return &tbl[i];
        if (tbl[i].ctx == NULL) {
            if (!create) return NULL;
            size_t j = tomb != (size_t)-1 ? tomb : i;
            memset(&tbl[j], 0, sizeof tbl[j]); tbl[j].ctx = c; tbl[j].enc = -1; tbl[j].id = next_id++; return &tbl[j];
        }
        if (tbl[i].ctx == (void *)1 && tomb == (size_t)-1) tomb = i;
    }
    if (create && tomb != (size_t)-1) { memset(&tbl[tomb], 0, sizeof tbl[tomb]); tbl[tomb].ctx = c; tbl[tomb].enc = -1; tbl[tomb].id = next_id++; return &tbl[tomb]; }
    if (create) emit_locked("CV_MONITOR_ERROR table_full");
    return NULL;
}
static void hex(char *o, const unsigned char *b, int n);
static const char *dirs(int e);
static void flush_done(st_t *s) {
    if (s && s->alg_logged) {
        char kf[17] = "-"; if (s->have_key) hex(kf, s->kfp, 8);
        const char *sig = s->tls12rec ? "tls12-record" : (s->seq_ok && s->epoch >= 2 ? "tls13-seq-nonce" : "none");
        emit_locked("CV_CTX dir=%s cipher=%s ctx=%lu key=%s caller=%s done=%lu epochs=%lu sig=%s", dirs(s->enc), s->cipher, s->id, kf, s->caller, s->done, s->epoch, sig);
        n_ctx++; s->done = 0; s->alg_logged = 0;
    }
}
static void drop(st_t *s) { if (s) { flush_done(s); OPENSSL_cleanse(s, sizeof *s); s->ctx = (void *)1; } }
static int is_aead(const char *n) { return strcasestr(n, "GCM") != NULL || strcasecmp(n, "ChaCha20-Poly1305") == 0; }
static const char *modname(const void *ra) {
    Dl_info di; if (!ra || !dladdr(ra, &di) || !di.dli_fname) return "?";
    const char *b = strrchr(di.dli_fname, '/'); return b ? b + 1 : di.dli_fname;
}
static const char *dirs(int e) { return e == 1 ? "enc" : e == 0 ? "dec" : "unknown"; }

static void on_init(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, const unsigned char *key, const unsigned char *iv, int enc, const void *ra) {
    pthread_mutex_lock(&mu);
    st_t *s = find(ctx, 1);
    if (!s) { pthread_mutex_unlock(&mu); return; }
    if (type) { flush_done(s); s->have_key = s->have_iv = s->consumed = s->internal_iv = s->params_mod = s->alg_logged = 0; s->has_iv0 = s->epoch = s->tls12rec = 0; s->id = next_id++; }
    if (type || !s->caller[0]) snprintf(s->caller, sizeof s->caller, "%s", modname(ra));
    if (enc != -1) s->enc = enc ? 1 : 0;  /* OpenSSL: -1 unchanged, non-zero encrypt (libssl passes 2) */
    const EVP_CIPHER *c = EVP_CIPHER_CTX_get0_cipher(ctx);
    const char *nm = c ? EVP_CIPHER_get0_name(c) : NULL;
    if (nm) { snprintf(s->cipher, sizeof s->cipher, "%s", nm); s->aead = is_aead(nm); }
    s->ivlen = EVP_CIPHER_CTX_get_iv_length(ctx);
    if (key) {
        if (s->alg_logged) { flush_done(s); s->id = next_id++; }   /* new key = new evidence unit */
        s->has_iv0 = 0; s->epoch = 0;
        int kl = EVP_CIPHER_CTX_get_key_length(ctx);
        if (kl > 0 && kl <= 64 && tok(s->kfp, "key", key, (size_t)kl, NULL, 0)) s->have_key = 1;
        else { s->have_key = 0; emit_locked("CV_MONITOR_ERROR key_token cipher=%s", s->cipher); }
        if (!iv) s->have_iv = 0;
    }
    if (iv) {
        if (s->ivlen > 0 && s->ivlen <= MAXIV) {
            memcpy(s->iv, iv, (size_t)s->ivlen); s->have_iv = 1; s->consumed = 0;
            if (!s->has_iv0) { memcpy(s->iv0, iv, (size_t)s->ivlen); s->has_iv0 = 1; s->epoch = 1; s->seq_ok = s->ivlen >= 8; }
            else {   /* RFC 8446 5.3: nonce_k = static_iv XOR pad(seq_k); expect seq_k = epoch index */
                unsigned long long k = s->epoch, x = 0; int ok = s->seq_ok;
                for (int j = 0; j < s->ivlen - 8 && ok; j++) if ((iv[j] ^ s->iv0[j]) != 0) ok = 0;
                for (int j = s->ivlen - 8; j < s->ivlen; j++) x = (x << 8) | (unsigned char)(iv[j] ^ s->iv0[j]);
                s->seq_ok = ok && x == k; s->epoch++;
            }
        }
        else { s->have_iv = 0; emit_locked("CV_UNSUPPORTED ivlen=%d cipher=%s", s->ivlen, s->cipher); }
    }
    pthread_mutex_unlock(&mu);
}

/* After a data-bearing call returned rc. */
static void on_use(EVP_CIPHER_CTX *ctx, const char *api, int rc) {
    pthread_mutex_lock(&mu);
    st_t *s = find(ctx, 0);
    if (!s) {
        const EVP_CIPHER *c = EVP_CIPHER_CTX_get0_cipher(ctx);
        const char *nm = c ? EVP_CIPHER_get0_name(c) : "?";
        if (rc == 1 && EVP_CIPHER_CTX_is_encrypting(ctx) && is_aead(nm)) emit_locked("CV_UNTRACKED_USE api=%s cipher=%s reason=unknown_context", api, nm);
        pthread_mutex_unlock(&mu); return;
    }
    char kf[17] = "-"; if (s->have_key) hex(kf, s->kfp, 8);
    if (rc == 1 && !s->alg_logged && s->cipher[0]) {
        emit_locked("CV_ALG dir=%s cipher=%s ctx=%lu key=%s caller=%s", dirs(s->enc), s->cipher, s->id, kf, s->caller);
        s->alg_logged = 1;
    }
    if (s->enc != 1 || !s->aead || s->internal_iv || s->params_mod || s->consumed) { pthread_mutex_unlock(&mu); return; }
    if (!s->have_key || !s->have_iv) {
        if (rc == 1) emit_locked("CV_UNTRACKED_USE api=%s cipher=%s reason=%s", api, s->cipher, !s->have_key ? "no_key" : "no_iv");
        pthread_mutex_unlock(&mu); return;
    }
    if (rc != 1) { emit_locked("CV_USE_FAILED api=%s cipher=%s ctx=%lu", api, s->cipher, s->id); pthread_mutex_unlock(&mu); return; }
    unsigned char t[32];
    if (!tok(t, "nonce", s->kfp, 32, s->iv, (size_t)s->ivlen)) { emit_locked("CV_MONITOR_ERROR nonce_token"); pthread_mutex_unlock(&mu); return; }
    char th[65]; hex(th, t, 32);
    emit_locked("CV_USE cipher=%s ivlen=%d ctx=%lu key=%s caller=%s token=%s", s->cipher, s->ivlen, s->id, kf, s->caller, th);
    s->consumed = 1; n_use++;
    pthread_mutex_unlock(&mu);
}

/* After a Final call returned rc. */
static void on_final(EVP_CIPHER_CTX *ctx, int rc) {
    if (rc != 1) return;
    pthread_mutex_lock(&mu);
    st_t *s = find(ctx, 0);
    if (s && s->cipher[0]) { s->done++; n_done++; }
    pthread_mutex_unlock(&mu);
}

/* ---------- digest / KDF ---------- */
static int dslot(const char *nm, const char *mod) {
    int i; for (i = 0; i < NDIG && dig[i].name[0]; i++) if (!strcmp(dig[i].name, nm) && !strcmp(dig[i].mod, mod)) return i;
    if (i == NDIG) return -1;
    snprintf(dig[i].name, sizeof dig[i].name, "%s", nm); snprintf(dig[i].mod, sizeof dig[i].mod, "%s", mod);
    emit_locked("CV_DIGEST name=%s caller=%s", nm, mod);
    return i;
}
static void on_digest(const EVP_MD *md, const void *ra, int final) {
    if (!md) return;
    const char *nm = EVP_MD_get0_name(md); if (!nm) return;
    const char *mod = modname(ra);
    pthread_mutex_lock(&mu);
    int i = dslot(nm, mod);
    if (i >= 0) { if (final) dig[i].fin++; else dig[i].init++; }
    pthread_mutex_unlock(&mu);
}
int EVP_DigestInit_ex(EVP_MD_CTX *c, const EVP_MD *t, ENGINE *e) {
    int top = depth == 0; depth++; int rc = real_EVP_DigestInit_ex(c, t, e); depth--;
    if (top && rc == 1) on_digest(t ? t : EVP_MD_CTX_get0_md(c), __builtin_return_address(0), 0);
    return rc;
}
int EVP_DigestInit_ex2(EVP_MD_CTX *c, const EVP_MD *t, const OSSL_PARAM p[]) {
    int top = depth == 0; depth++; int rc = real_EVP_DigestInit_ex2(c, t, p); depth--;
    if (top && rc == 1) on_digest(t ? t : EVP_MD_CTX_get0_md(c), __builtin_return_address(0), 0);
    return rc;
}
int EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned int *s) {
    const EVP_MD *m = EVP_MD_CTX_get0_md(c);
    int top = depth == 0; depth++; int rc = real_EVP_DigestFinal_ex(c, md, s); depth--;
    if (top && rc == 1) on_digest(m, __builtin_return_address(0), 1);
    return rc;
}
int PKCS5_PBKDF2_HMAC(const char *pass, int passlen, const unsigned char *salt, int saltlen, int iter, const EVP_MD *md, int keylen, unsigned char *out) {
    int top = depth == 0; depth++; int rc = real_PKCS5_PBKDF2_HMAC(pass, passlen, salt, saltlen, iter, md, keylen, out); depth--;
    if (top) {
        const char *mod = modname(__builtin_return_address(0));
        pthread_mutex_lock(&mu);
        emit_locked("CV_KDF alg=PBKDF2-HMAC md=%s iter=%d saltlen=%d keylen=%d ok=%d caller=%s", md ? EVP_MD_get0_name(md) : "?", iter, saltlen, keylen, rc == 1, mod);
        pthread_mutex_unlock(&mu);
    }
    return rc;
}

/* ---------- cipher hooks ---------- */
#define INIT_HOOK(call, enc) int top = depth == 0; depth++; int rc = call; depth--; \
    if (rc == 1 && top) on_init(ctx, t, k, iv, enc, __builtin_return_address(0)); return rc;
int EVP_EncryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *t, const unsigned char *k, const unsigned char *iv) { INIT_HOOK(real_EVP_EncryptInit(ctx, t, k, iv), 1) }
int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *t, ENGINE *e, const unsigned char *k, const unsigned char *iv) { INIT_HOOK(real_EVP_EncryptInit_ex(ctx, t, e, k, iv), 1) }
int EVP_EncryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *t, const unsigned char *k, const unsigned char *iv, const OSSL_PARAM p[]) { INIT_HOOK(real_EVP_EncryptInit_ex2(ctx, t, k, iv, p), 1) }
int EVP_DecryptInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *t, const unsigned char *k, const unsigned char *iv) { INIT_HOOK(real_EVP_DecryptInit(ctx, t, k, iv), 0) }
int EVP_DecryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *t, ENGINE *e, const unsigned char *k, const unsigned char *iv) { INIT_HOOK(real_EVP_DecryptInit_ex(ctx, t, e, k, iv), 0) }
int EVP_DecryptInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *t, const unsigned char *k, const unsigned char *iv, const OSSL_PARAM p[]) { INIT_HOOK(real_EVP_DecryptInit_ex2(ctx, t, k, iv, p), 0) }
int EVP_CipherInit(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *t, const unsigned char *k, const unsigned char *iv, int enc) { INIT_HOOK(real_EVP_CipherInit(ctx, t, k, iv, enc), enc) }
int EVP_CipherInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *t, ENGINE *e, const unsigned char *k, const unsigned char *iv, int enc) { INIT_HOOK(real_EVP_CipherInit_ex(ctx, t, e, k, iv, enc), enc) }
int EVP_CipherInit_ex2(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *t, const unsigned char *k, const unsigned char *iv, int enc, const OSSL_PARAM p[]) { INIT_HOOK(real_EVP_CipherInit_ex2(ctx, t, k, iv, enc, p), enc) }

int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr) {
    int top = depth == 0; depth++; int rc = real_EVP_CIPHER_CTX_ctrl(ctx, type, arg, ptr); depth--;
    if (rc > 0 && top) {
        pthread_mutex_lock(&mu);
        st_t *s = find(ctx, 0);
        if (s) {
            if (type == EVP_CTRL_AEAD_SET_IVLEN) { s->ivlen = arg; s->have_iv = 0; }
            if (type == EVP_CTRL_AEAD_TLS1_AAD) s->tls12rec = 1;
            if (type == EVP_CTRL_AEAD_SET_IVLEN) { }
            else if (type == EVP_CTRL_GCM_SET_IV_FIXED || type == EVP_CTRL_GCM_IV_GEN || type == EVP_CTRL_GCM_SET_IV_INV || type == EVP_CTRL_AEAD_TLS1_AAD) {
                if (!s->internal_iv && s->enc == 1) emit_locked("CV_UNSUPPORTED internal_iv cipher=%s ctrl=0x%x ctx=%lu", s->cipher, type, s->id);
                s->internal_iv = 1;
            }
        }
        pthread_mutex_unlock(&mu);
    }
    return rc;
}
int EVP_CIPHER_CTX_set_params(EVP_CIPHER_CTX *ctx, const OSSL_PARAM params[]) {
    int top = depth == 0; depth++; int rc = real_EVP_CIPHER_CTX_set_params(ctx, params); depth--;
    if (rc == 1 && top && params) {
        pthread_mutex_lock(&mu);
        st_t *s = find(ctx, 0);
        if (s) for (const OSSL_PARAM *p = params; p->key; p++) if (!strcmp(p->key, OSSL_CIPHER_PARAM_TLS_VERSION)) s->tls12rec = 1;
        if (s && s->aead) {
            for (const OSSL_PARAM *p = params; p->key; p++) {
                if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_IVLEN)) { size_t v = 0; if (OSSL_PARAM_get_size_t(p, &v)) { s->ivlen = (int)v; s->have_iv = 0; } }
                else if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAGLEN) || !strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAG)) { }
                else { if (!s->params_mod && s->enc == 1) emit_locked("CV_UNSUPPORTED params key=%s cipher=%s ctx=%lu", p->key, s->cipher, s->id); s->params_mod = 1; }
            }
        }
        pthread_mutex_unlock(&mu);
    }
    return rc;
}

#define USE_HOOK(call, api) int top = depth == 0; depth++; int rc = call; depth--; if (top) on_use(ctx, api, rc); return rc;
#define FIN_HOOK(call, api) int top = depth == 0; depth++; int rc = call; depth--; if (top) { on_use(ctx, api, rc); on_final(ctx, rc); } return rc;
int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *o, int *ol, const unsigned char *i, int il) { USE_HOOK(real_EVP_EncryptUpdate(ctx, o, ol, i, il), "EncryptUpdate") }
int EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *o, int *ol, const unsigned char *i, int il) { USE_HOOK(real_EVP_DecryptUpdate(ctx, o, ol, i, il), "DecryptUpdate") }
int EVP_CipherUpdate(EVP_CIPHER_CTX *ctx, unsigned char *o, int *ol, const unsigned char *i, int il) { USE_HOOK(real_EVP_CipherUpdate(ctx, o, ol, i, il), "CipherUpdate") }
int EVP_EncryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *o, int *ol) { FIN_HOOK(real_EVP_EncryptFinal(ctx, o, ol), "EncryptFinal") }
int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *o, int *ol) { FIN_HOOK(real_EVP_EncryptFinal_ex(ctx, o, ol), "EncryptFinal_ex") }
int EVP_DecryptFinal(EVP_CIPHER_CTX *ctx, unsigned char *o, int *ol) { FIN_HOOK(real_EVP_DecryptFinal(ctx, o, ol), "DecryptFinal") }
int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *o, int *ol) { FIN_HOOK(real_EVP_DecryptFinal_ex(ctx, o, ol), "DecryptFinal_ex") }
int EVP_CipherFinal(EVP_CIPHER_CTX *ctx, unsigned char *o, int *ol) { FIN_HOOK(real_EVP_CipherFinal(ctx, o, ol), "CipherFinal") }
int EVP_CipherFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *o, int *ol) { FIN_HOOK(real_EVP_CipherFinal_ex(ctx, o, ol), "CipherFinal_ex") }
int EVP_Cipher(EVP_CIPHER_CTX *ctx, unsigned char *o, const unsigned char *i, unsigned int il) {
    int top = depth == 0; depth++; int rc = real_EVP_Cipher(ctx, o, i, il); depth--;
    /* EVP_Cipher returns bytes written (>=0) or -1 for some ciphers, 1/0 for others */
    if (top) on_use(ctx, "Cipher", rc >= 0 ? 1 : 0);
    return rc;
}

int EVP_CIPHER_CTX_copy(EVP_CIPHER_CTX *out, const EVP_CIPHER_CTX *in) {
    int top = depth == 0; depth++; int rc = real_EVP_CIPHER_CTX_copy(out, in); depth--;
    if (top) {
        pthread_mutex_lock(&mu);
        st_t *src = find((EVP_CIPHER_CTX *)in, 0);
        st_t *dst = find(out, rc == 1 && src != NULL);
        if (rc == 1 && src && dst) { EVP_CIPHER_CTX *keep = dst->ctx; unsigned long id = dst->id; *dst = *src; dst->ctx = keep; dst->id = id; dst->alg_logged = 0; }
        else if (dst) drop(dst);
        pthread_mutex_unlock(&mu);
    }
    return rc;
}
int EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX *ctx) {
    if (depth == 0) { pthread_mutex_lock(&mu); drop(find(ctx, 0)); pthread_mutex_unlock(&mu); }
    depth++; int rc = real_EVP_CIPHER_CTX_reset(ctx); depth--; return rc;
}
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx) {
    if (depth == 0 && ctx) { pthread_mutex_lock(&mu); drop(find(ctx, 0)); pthread_mutex_unlock(&mu); }
    depth++; real_EVP_CIPHER_CTX_free(ctx); depth--;
}
