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
#include <pqc/hybrid.h>
#include <openssl/ecdh.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/md5.h>
#include <pqc/hybrid.h>


/* ── RSA 키 생성 (양자 취약) ──────────────────────────────────── */
void generate_rsa_key(unsigned char *pk, unsigned char *sk) {
    pqc_hybrid_kem_t *hkem = pqc_hybrid_kem_new("X25519", "ML-KEM-768");
    if (!hkem) {
        fprintf(stderr, "Hybrid KEM 초기화 실패\n");
        return;
    }
    if (pqc_hybrid_kem_keypair(hkem, pk, sk) != PQC_OK) {
        fprintf(stderr, "키 생성 실패\n");
    }
    pqc_hybrid_kem_free(hkem);
void generate_rsa_key(unsigned char *pk, unsigned char *sk) {
    /* Ed25519(기존 EdDSA) + ML-DSA-65(PQC) 하이브리드 */
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("Ed25519", "ML-DSA-65");
    if (!hsig) {
        fprintf(stderr, "hsig 초기화 실패\n");
        return;
    }
int sign_rsa(const unsigned char *msg, size_t msg_len, const unsigned char *sk, unsigned char *sig, size_t *siglen) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("Ed25519", "ML-DSA-65");
    if (!hsig) return -1;
    int status = pqc_hybrid_sig_sign(hsig, sig, siglen, msg, msg_len, sk);
    pqc_hybrid_sig_free(hsig);
    return status;
}

    /* 1) 키쌍 생성 */
    if (pqc_hybrid_sig_keypair(hsig, pk, sk) != PQC_OK) {
        fprintf(stderr, "키 생성 실패\n");
    }

    pqc_hybrid_sig_free(hsig);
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

int encrypt_rsa(const unsigned char *plaintext, int plaintext_len, const unsigned char *pk, unsigned char *ciphertext, unsigned char *shared_secret) {
    pqc_hybrid_kem_t *hkem = pqc_hybrid_kem_new("X25519", "ML-KEM-768");
    if (!hkem) return -1;
    int return_code = PQC_OK;
    if(pqc_hybrid_kem_encaps(hkem, ciphertext, shared_secret, pk) != PQC_OK) return_code = PQC_ERROR;
    pqc_hybrid_kem_free(hkem);
    return return_code;
}

/* ── RSA 서명 (양자 취약) ────────────────────────────────────── */
int sign_rsa(const unsigned char *msg, size_t msg_len, unsigned char *sk, unsigned char *sig, unsigned int *siglen) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("Ed25519", "ML-DSA-65");
    if (!hsig) {
        fprintf(stderr, "Hybrid SIG 초기화 실패\n");
        return -1;
    }
    int ret = pqc_hybrid_sig_sign(hsig, sig, (size_t*)siglen, msg, msg_len, sk);
    pqc_hybrid_sig_free(hsig);
    return ret;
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
void hash_md5(const unsigned char *data, size_t len, unsigned char *digest) { // MD5 -> SHA-256
    EVP_MD_CTX *mdctx = NULL;  // Message Digest Context
    const EVP_MD *md = EVP_sha256(); // Use SHA-256

    mdctx = EVP_MD_CTX_new(); // Create context
    if (mdctx == NULL) {
        fprintf(stderr, "EVP_MD_CTX_new failed\n");
        return; // or handle error as appropriate
    }
    EVP_DigestInit_ex(mdctx, md, NULL); // init context w/ SHA-256
    EVP_DigestUpdate(mdctx, data, len);  // hash the input data
    EVP_DigestFinal_ex(mdctx, digest, NULL); // write hash to digest
    EVP_MD_CTX_free(mdctx); // Free the context
}
int main(void) {
    unsigned char pk[1024]; // Public key buffer
    unsigned char sk[1024]; // Secret key buffer
    generate_rsa_key(pk, sk);
    unsigned char pk[1024]; // 충분히 큰 크기로 할당
    unsigned char sk[1024]; // 충분히 큰 크기로 할당
    generate_rsa_key(pk, sk);
    printf("PQC key generated\n");


    EC_KEY *ec = generate_ec_key();
    printf("EC key generated\n");
    EC_KEY_free(ec);


    return 0;
}
