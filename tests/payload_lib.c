/* Review counterexample (v0.6): an ordinary application library using nonce_i = nonce_0 XOR i. */
#include <openssl/evp.h>
#include <string.h>
int payload_encrypt4(void){unsigned char k[32]={1},n0[12]={7,7,7},n[12],m[16]={0},o[32],t[16];int l;
 EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();EVP_CipherInit_ex(c,EVP_aes_256_gcm(),NULL,NULL,NULL,1);EVP_CipherInit_ex(c,NULL,NULL,k,NULL,1);
 for(int i=0;i<4;i++){memcpy(n,n0,12);n[11]^=(unsigned char)i;EVP_CipherInit_ex(c,NULL,NULL,NULL,n,1);EVP_CipherUpdate(c,o,&l,m,16);EVP_CipherFinal_ex(c,o+l,&l);EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_GET_TAG,16,t);}
 EVP_CIPHER_CTX_free(c);return 0;}
