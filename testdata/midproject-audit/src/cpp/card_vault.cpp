#include <openssl/evp.h>
#include <openssl/rsa.h>

#define CARD_KEY_BITS 1024

const EVP_MD* legacy_card_hash() {
    return EVP_md5();
}

const EVP_CIPHER* legacy_card_cipher() {
    return EVP_des_cbc();
}

RSA* legacy_card_rsa() {
    return RSA_generate_key(CARD_KEY_BITS, RSA_F4, nullptr, nullptr);
}
