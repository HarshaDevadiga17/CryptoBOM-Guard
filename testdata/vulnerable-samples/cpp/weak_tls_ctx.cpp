#include <openssl/evp.h>
#include <openssl/ssl.h>

#define LEGACY_CIPHER_LIST "RC4-MD5:DES-CBC-SHA"

const EVP_MD* legacy_sha1() {
    return EVP_sha1();
}

void configure_legacy_ssl(SSL_CTX* ctx) {
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    SSL_CTX_set_cipher_list(ctx, LEGACY_CIPHER_LIST);
}
