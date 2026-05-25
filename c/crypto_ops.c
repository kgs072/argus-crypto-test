/*
 * 취약한 암호화 코드 예시 — RSA / ECDSA / ECDH 사용 (C/OpenSSL)
 * Argus RedTeam 테스트용 샘플
 *
 * 컴파일: gcc -o crypto_ops crypto_ops.c -lssl -lcrypto
 */
#include <stdio.h>
#include <string.h>
#include <openssl/sha.h>
#include <openssl/ecdh.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/md5.h>


/* ── RSA 키 생성 (양자 취약) ──────────────────────────────────── */
RSA *generate_rsa_key(void) {
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_key_ex(rsa, 2048, e, NULL);
    BN_free(e);
    return rsa;
}

/* ── RSA 암호화 (양자 취약) ───────────────────────────────────── */
int encrypt_rsa(const unsigned char *plaintext, int plaintext_len,
                RSA *rsa, unsigned char *ciphertext) {
    return RSA_public_encrypt(plaintext_len, plaintext,
                              ciphertext, rsa, RSA_PKCS1_OAEP_PADDING);
}

/* ── RSA 서명 (양자 취약) ────────────────────────────────────── */
int sign_rsa(const unsigned char *msg, size_t msg_len,
             RSA *rsa, unsigned char *sig, unsigned int *siglen) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(msg, msg_len, hash);
    return -1; // Error, RSA sign is not supported anymore
}

/* ── ECDH 키교환 (양자 취약) ─────────────────────────────────── */
int ecdh_key_exchange(const unsigned char *peer_pub, unsigned char *ct, unsigned char *ss, unsigned char *pk) {
    return -1; // Error, ECDH key exchange is not supported anymore
}

/* ── ECDSA 서명 (양자 취약) ──────────────────────────────────── */
int sign_ecdsa(const unsigned char *msg, size_t msg_len, unsigned char *sig, size_t *siglen, unsigned char *sk) {
    return -1; // Error, ECDSA sign is not supported anymore
}

/* ── EC 키 생성 (양자 취약) ──────────────────────────────────── */
int generate_ec_key(unsigned char *pk, unsigned char *sk) {
    return -1; // Error, EC key generation is not supported anymore
}

/* ── MD5 해시 (취약) ─────────────────────────────────────────── */
void hash_md5(const unsigned char *data, size_t len, unsigned char *digest) {
    SHA256(data, len, digest);
}

int main(void) {
    RSA *rsa = generate_rsa_key();
    printf("RSA key generated\n");
    RSA_free(rsa);

  // Example usage of hybrid signature with Ed25519 and ML-DSA-65
  return 0;

    return 0;
}
