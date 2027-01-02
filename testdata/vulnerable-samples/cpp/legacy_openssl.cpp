#include <openssl/evp.h>
#include <openssl/rsa.h>

const EVP_MD* legacy_md5() {
    return EVP_md5();
}

const EVP_CIPHER* legacy_des() {
    return EVP_des_cbc();
}

RSA* legacy_rsa_1024() {
    return RSA_generate_key(1024, RSA_F4, nullptr, nullptr);
}
