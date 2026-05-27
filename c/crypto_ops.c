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
#include <pqc/hybrid.h>


/* ── RSA 키 생성 (양자 취약) ──────────────────────────────────── */RSA *generate_rsa_key(void) {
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
int ecdh_key_exchange(const unsigned char *pk, const unsigned char *sk, unsigned char *ct, unsigned char *ss) {
    /* X25519 + ML-KEM-768 하이브리드 KEM */
    pqc_hybrid_kem_t *hkem = pqc_hybrid_kem_new("X25519", "ML-KEM-768");
    if (!hkem) { fprintf(stderr, "hkem 초기화 실패\n"); return -1; }

    // 키 교환
    if (pqc_hybrid_kem_encaps(hkem, ct, ss, pk) != PQC_OK) {
        pqc_hybrid_kem_free(hkem); // 컨텍스트 해제
        return -1;
    }

    pqc_hybrid_kem_free(hkem); // 컨텍스트 해제
    return 0;
}

/* ── ECDSA 서명 (양자 취약) ──────────────────────────────────── */
unsigned char *sign_ecdsa(const unsigned char *msg, size_t msglen, const unsigned char *sk, unsigned char *signature, size_t *siglen) {
    /* Ed25519 + ML-DSA-65 하이브리드 서명 */
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("Ed25519", "ML-DSA-65");
    if (!hsig) { fprintf(stderr, "hsig 초기화 실패\n"); return NULL; }

    if (pqc_hybrid_sig_sign(hsig, signature, siglen, msg, msglen, sk) != PQC_OK) {
        pqc_hybrid_sig_free(hsig); // 컨텍스트 해제
        return NULL;
    }

    pqc_hybrid_sig_free(hsig); // 컨텍스트 해제
    return signature;
}

/* ── EC 키 생성 (양자 취약) ──────────────────────────────────── */
int generate_ec_key(unsigned char *pk, unsigned char *sk) {
    /* Ed25519 + ML-DSA-65 하이브리드 서명 */
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("Ed25519", "ML-DSA-65");
    if (!hsig) { fprintf(stderr, "hsig 초기화 실패\n"); return -1; }

    // 키 생성
    if (pqc_hybrid_sig_keypair(hsig, pk, sk) != PQC_OK) {
        pqc_hybrid_sig_free(hsig); // 컨텍스트 해제
        return -1;
    }

    pqc_hybrid_sig_free(hsig); // 컨텍스트 해제
    return 0;
}

/* ── MD5 해시 (취약) ─────────────────────────────────────────── */void hash_md5(const unsigned char *data, size_t len, unsigned char *digest) {
    MD5(data, len, digest);
}

int main(void) {
    unsigned char pk[1024];
    unsigned char sk[2048];

    if (generate_ec_key(pk, sk) == 0) {
        printf("PQC key generated\n");
    } else {
        printf("PQC key generation failed\n");
        return 1; // 종료 코드 1로 변경
    }

    return 0;
}