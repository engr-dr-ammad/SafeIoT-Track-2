/* Trusted, single-threaded test fixture. Never use these deterministic test keys in production. */
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
static int encrypt(unsigned k,unsigned n,unsigned m){
 unsigned char key[16]={0},iv[12]={0},msg[16]={0},out[64],tag[16];
 key[0]=k;iv[0]=n;msg[0]=m;int len=0,total=0;
 EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();
 int ok=c && EVP_EncryptInit_ex2(c,EVP_aes_128_gcm(),key,iv,NULL)==1 && EVP_EncryptUpdate(c,out,&len,msg,sizeof msg)==1;
 total=len; if(ok)ok=EVP_EncryptFinal_ex(c,out+total,&len)==1 && EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,tag)==1;
 EVP_CIPHER_CTX_free(c);return ok;
}
int main(void){unsigned k,n,m;unsigned count=0;while(scanf("%u %u %u",&k,&n,&m)==3){if(k>255||n>255||m>255||!encrypt(k,n,m))return 2;count++;}printf("completed=%u\n",count);return 0;}
