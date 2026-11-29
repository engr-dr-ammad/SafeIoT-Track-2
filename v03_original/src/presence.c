/* Native inventory/coverage demonstration, not a general source scanner. */
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
static int digest(const EVP_MD *md) {
    unsigned char out[EVP_MAX_MD_SIZE]; unsigned int n=0;
    return EVP_Digest("sensor",6,out,&n,md,NULL)==1;
}
/* Deliberately retained in the test binary, unreachable from this main. */
__attribute__((used,noinline)) static int retired(void) {
    return digest(EVP_md5()); /* ASSET:MD5 */
}
int main(int argc,char **argv) {
    if(argc!=2)return 2;
    if(!digest(EVP_sha256()))return 3; /* ASSET:SHA-256 */
    if(strcmp(argv[1],"extended")==0) {
        if(!digest(EVP_sha512()))return 3; /* ASSET:SHA-512 */
    } else if(strcmp(argv[1],"standard")!=0)return 2;
    puts("ok");return 0;
}
