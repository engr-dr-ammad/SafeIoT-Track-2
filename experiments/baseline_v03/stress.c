/* Trusted synthetic workloads only. No production keys. */
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
int main(void){unsigned k,n,m,mode; unsigned count=0; unsigned char digest[32]={0};
 while(scanf("%u %u %u %u",&k,&n,&m,&mode)==4){
 unsigned char key[32]={0},iv[12]={0},msg[16]={0},out[64]={0},tag[16]={0};
 for(int j=0;j<4;j++){key[j]=(k>>(8*j))&255;iv[j]=(n>>(8*j))&255;msg[j]=(m>>(8*j))&255;}
 EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new(); if(!c)return 2; int len=0,total=0,ok;
 if(mode==1)ok=EVP_EncryptInit_ex(c,EVP_aes_128_gcm(),NULL,key,iv);
 else if(mode==2)ok=EVP_EncryptInit_ex2(c,EVP_aes_256_gcm(),key,iv,NULL);
 else if(mode==3)ok=EVP_EncryptInit_ex2(c,EVP_aes_128_gcm(),key,iv,NULL);
 else if(mode==4){ok=EVP_EncryptInit_ex2(c,EVP_aes_128_gcm(),NULL,NULL,NULL);if(ok)ok=EVP_EncryptInit_ex2(c,NULL,key,iv,NULL);}
 else ok=EVP_EncryptInit_ex2(c,EVP_aes_128_gcm(),key,iv,NULL);
 if(!ok)return 3;
 if(mode==3){EVP_CIPHER_CTX_free(c);continue;}
 if(mode==5){if(!EVP_EncryptUpdate(c,out,&len,msg,8))return 4;total=len;if(!EVP_EncryptUpdate(c,out+total,&len,msg+8,8))return 4;total+=len;}
 else {if(!EVP_EncryptUpdate(c,out,&len,msg,16))return 4;total=len;}
 if(!EVP_EncryptFinal_ex(c,out+total,&len))return 5;total+=len;if(!EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,tag))return 6;
 // Rolling digest over actual ciphertext and tag verifies instrumentation transparency.
 unsigned char d[80];memcpy(d,digest,32);memcpy(d+32,out,total);memcpy(d+32+total,tag,16);SHA256(d,48+total,digest);count++;EVP_CIPHER_CTX_free(c);
 } printf("completed=%u digest=",count);for(int j=0;j<32;j++)printf("%02x",digest[j]);puts("");return 0;}
