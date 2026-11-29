/* Development interposer for fresh, single-threaded AES-128-GCM contexts.
 * Only complete explicit ex2 init and successful final are monitored. No raw key or IV is emitted.
 * Unsupported init, context reuse, other APIs, and cross-process comparisons are out of scope. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static unsigned char secret[32];static int ready=0;
static struct {EVP_CIPHER_CTX *ctx; unsigned char token[32];} slots[256];
static int lookup(EVP_CIPHER_CTX *c){for(int i=0;i<256;i++)if(slots[i].ctx==c)return i;return -1;}
static void clear(int i){if(i>=0){OPENSSL_cleanse(slots[i].token,32);slots[i].ctx=NULL;}}
int EVP_EncryptInit_ex2(EVP_CIPHER_CTX *ctx,const EVP_CIPHER *type,const unsigned char *key,const unsigned char *iv,const OSSL_PARAM params[]){
 int (*real)(EVP_CIPHER_CTX*,const EVP_CIPHER*,const unsigned char*,const unsigned char*,const OSSL_PARAM*)=dlsym(RTLD_NEXT,"EVP_EncryptInit_ex2");if(!real)abort();
 int rc=real(ctx,type,key,iv,params);clear(lookup(ctx));
 if(rc!=1||!type||!key||!iv||params||!EVP_CIPHER_is_a(type,"AES-128-GCM")||EVP_CIPHER_CTX_get_key_length(ctx)!=16||EVP_CIPHER_CTX_get_iv_length(ctx)!=12){fprintf(stderr,"CV_UNSUPPORTED_INIT\n");return rc;}
 if(!ready){if(RAND_bytes(secret,sizeof secret)!=1){fprintf(stderr,"CV_MONITOR_ERROR\n");return rc;}ready=1;}
 int i;for(i=0;i<256 && slots[i].ctx;i++);if(i==256){fprintf(stderr,"CV_MONITOR_ERROR\n");return rc;}
 unsigned char data[28];memcpy(data,key,16);memcpy(data+16,iv,12);unsigned len=0;
 if(!HMAC(EVP_sha256(),secret,32,data,sizeof data,slots[i].token,&len)||len!=32){fprintf(stderr,"CV_MONITOR_ERROR\n");OPENSSL_cleanse(data,sizeof data);return rc;}
 OPENSSL_cleanse(data,sizeof data);slots[i].ctx=ctx;return rc;
}
int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx,unsigned char *out,int *outl){
 int (*real)(EVP_CIPHER_CTX*,unsigned char*,int*)=dlsym(RTLD_NEXT,"EVP_EncryptFinal_ex");if(!real)abort();int rc=real(ctx,out,outl);int i=lookup(ctx);
 if(rc==1&&i>=0){fprintf(stderr,"CV_GCM_COMPLETE ");for(int j=0;j<32;j++)fprintf(stderr,"%02x",slots[i].token[j]);fprintf(stderr,"\n");}else fprintf(stderr,"CV_UNOBSERVED_FINAL\n");clear(i);return rc;
}
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx){void (*real)(EVP_CIPHER_CTX*)=dlsym(RTLD_NEXT,"EVP_CIPHER_CTX_free");if(!real)abort();if(ctx)clear(lookup(ctx));real(ctx);}
