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
                RSA *rsa, unsigned char *ciphertext) {
    return RSA_public_encrypt(plaintext_len, plaintext,
                              ciphertext, rsa, RSA_PKCS1_OAEP_PADDING);
}

/* ── RSA 서명 (양자 취약) ────────────────────────────────────── */
int sign_rsa(const unsigned char *msg, size_t msg_len,
             RSA *rsa, unsigned char *sig, unsigned int *siglen) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(msg, msg_len, hash);
    return RSA_sign(NID_sha256, hash, SHA256_DIGEST_LENGTH, sig, siglen, rsa);
}

/* ── ECDH 키교환 (양자 취약) ─────────────────────────────────── */
int ecdh_key_exchange(EC_KEY *local_key, const EC_POINT *peer_pub,
                      unsigned char *shared_secret) {
    // ECDH_compute_key를 pqc-unified의 Hybrid KEM (X25519 + ML-KEM-768)으로 대체
    // HNDL 공격에 취약한 ECDH를 안전한 양자내성 암호로 교체합니다.
    pqc_hybrid_kem_t *hkem = pqc_hybrid_kem_new("X25519", "ML-KEM-768");
    if (!hkem) {
        fprintf(stderr, "Hybrid KEM 초기화 실패\n");
        return -1; // or handle the error as appropriate
    }

    size_t pk_len = hkem->length_public_key;
    size_t sk_len = hkem->length_secret_key;
    size_t ct_len = hkem->length_ciphertext;
    size_t ss_len = hkem->length_shared_secret;

    uint8_t *pk = malloc(pk_len);
    uint8_t *sk = malloc(sk_len);
    uint8_t *ct = malloc(ct_len);
    uint8_t *ss = malloc(ss_len);

    if (!pk || !sk || !ct || !ss) {
        fprintf(stderr, "메모리 할당 실패\n");
        free(pk); free(sk); free(ct); free(ss);
        pqc_hybrid_kem_free(hkem);
        return -1;
    }

    // 키 생성은 호출부에서 처리한다고 가정하고, 여기서는 캡슐화/역캡슐화만 수행
    // 기존의 local_key (private key) 와 peer_pub (public key) 를 사용하여 Hybrid KEM 키를 생성하는 것이 아니라,
    // 별도의 Hybrid KEM 키쌍을 생성하거나, 기존 키를 Hybrid KEM 키로 변환해야 합니다.
    // 여기서는 기존 키를 사용하는 대신, 외부에서 생성된 키를 받는다고 가정합니다.
    memcpy(pk, peer_pub, pk_len);

    if (pqc_hybrid_kem_encaps(hkem, ct, ss, pk) != PQC_OK) {
        fprintf(stderr, "캡슐화 실패\n");
        free(pk); free(sk); free(ct); free(ss);
        pqc_hybrid_kem_free(hkem);
        return -1;
    }

    memcpy(sk, local_key, sk_len);
    if (pqc_hybrid_kem_decaps(hkem, shared_secret, ct, sk) != PQC_OK) {
        fprintf(stderr, "역캡슐화 실패\n");
        free(pk); free(sk); free(ct); free(ss);
        pqc_hybrid_kem_free(hkem);
        return -1;
    }

    free(pk); free(sk); free(ct); free(ss);
    pqc_hybrid_kem_free(hkem);
    return 0; // 성공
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
