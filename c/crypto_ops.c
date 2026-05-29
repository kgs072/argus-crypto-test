/*
 * 취약한 암호화 코드 예시 — RSA / ECDSA / ECDH 사용 (C/OpenSSL)
 * Argus RedTeam 테스트용 샘플
 *
 * 컴파일: gcc -o crypto_ops crypto_ops.c -lssl -lcrypto
 */
#include <stdio.h>
#include <string.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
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
                unsigned char *public_key, unsigned char *ciphertext) {
    // ML-KEM-768 캡슐화로 RSA 암호화 대체
    pqc_hybrid_kem_t *hkem = pqc_hybrid_kem_new("X25519", "ML-KEM-768");
    if (!hkem) {
        fprintf(stderr, "hkem 초기화 실패\n");
        return -1;
    }

    size_t ciphertext_len = hkem->length_ciphertext;
    size_t shared_secret_len = hkem->length_shared_secret;

    unsigned char *shared_secret = malloc(shared_secret_len);
    if (!shared_secret) {
        fprintf(stderr, "shared_secret malloc 실패\n");
        pqc_hybrid_kem_free(hkem);
        return -1;
    }

    // 공개키로 캡슐화
    int encaps_result = pqc_hybrid_kem_encaps(hkem, ciphertext, shared_secret, public_key);
    if (encaps_result != PQC_OK) {
        fprintf(stderr, "pqc_hybrid_kem_encaps 실패\n");
        free(shared_secret);
        pqc_hybrid_kem_free(hkem);
        return -1;
    }

    // 이후 shared_secret을 사용하여 대칭키 암호화 수행
    free(shared_secret);
    pqc_hybrid_kem_free(hkem);
    return (int)ciphertext_len; // 암호문 길이 반환
}

/* ── RSA 서명 (양자 취약) ────────────────────────────────────── */
int sign_rsa(const unsigned char *msg, size_t msg_len,             RSA *rsa, unsigned char *sig, unsigned int *siglen) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(msg, msg_len, hash);
    return RSA_sign(NID_sha256, hash, SHA256_DIGEST_LENGTH, sig, siglen, rsa);
}

/* ── ECDH 키교환 (양자 취약) ─────────────────────────────────── */
int ecdh_key_exchange(EC_KEY *local_key, const EC_POINT *peer_pub,
                      unsigned char *shared_secret) {
    return ECDH_compute_key(shared_secret, 32, peer_pub, local_key, NULL);
}

/* ── ECDSA 서명 (양자 취약) ──────────────────────────────────── */
ECDSA_SIG *sign_ecdsa(const unsigned char *hash, int hash_len, EC_KEY *key) {
    return ECDSA_do_sign(hash, hash_len, key);
}

/* ── EC 키 생성 (양자 취약) ──────────────────────────────────── */
EC_KEY *generate_ec_key(void) {
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(key);
    return key;
}

/* ── MD5 해시 (취약) ─────────────────────────────────────────── */
void hash_md5(const unsigned char *data, size_t len, unsigned char *digest) {
    MD5(data, len, digest);
}

int main(void) {
    RSA *rsa = generate_rsa_key();
    printf("RSA key generated\n");
    RSA_free(rsa);

    EC_KEY *ec = generate_ec_key();
    printf("EC key generated\n");
    EC_KEY_free(ec);

    return 0;
}
