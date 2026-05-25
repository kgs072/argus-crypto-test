/*
 * 취약한 암호화 코드 예시 — RSA / ECDSA / ECDH 사용 (C/OpenSSL)
 * Argus RedTeam 테스트용 샘플
 *
 * 컴파일: gcc -o crypto_ops crypto_ops.c -lssl -lcrypto
 */
#include <stdio.h>
#include <string.h>
#include <openssl/sha.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/ecdh.h>
#include <openssl/evp.h>
#include <openssl/sha.h>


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
int ecdh_key_exchange(unsigned char *pk, unsigned char *sk, unsigned char *ct, unsigned char *shared_secret) {
    pqc_hybrid_kem_t *hkem = pqc_hybrid_kem_new("X25519", "ML-KEM-768");
    if (!hkem) {
        fprintf(stderr, "hkem 초기화 실패\n");
        return -1;
    }

    if (pqc_hybrid_kem_decaps(hkem, shared_secret, ct, sk) != PQC_OK) {
        fprintf(stderr, "키 교환 실패\n");
        pqc_hybrid_kem_free(hkem);
        return -1;
    }

    pqc_hybrid_kem_free(hkem);
    return 0;
}

/* ── ECDSA 서명 (양자 취약) ──────────────────────────────────── */
int sign_ecdsa(const unsigned char *msg, size_t msglen, unsigned char *pk, unsigned char *sk, unsigned char *sig, size_t *siglen) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("ECDSA-P256", "ML-DSA-65");
    if (!hsig) {
        fprintf(stderr, "hsig 초기화 실패\n");
        return -1;
    }

    if (pqc_hybrid_sig_sign(hsig, sig, siglen, msg, msglen, sk) != PQC_OK) {
        fprintf(stderr, "서명 생성 실패\n");
        pqc_hybrid_sig_free(hsig);
        return -1;
    }

    pqc_hybrid_sig_free(hsig);
    return 0;
}

/* ── EC 키 생성 (양자 취약) ──────────────────────────────────── */
void generate_ec_key(unsigned char *pk, unsigned char *sk) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("ECDSA-P256", "ML-DSA-65");
    if (!hsig) {
        fprintf(stderr, "hsig 초기화 실패\n");
        return;
    }

    if (pqc_hybrid_sig_keypair(hsig, pk, sk) != PQC_OK) {
        fprintf(stderr, "키 생성 실패\n");
    }

    pqc_hybrid_sig_free(hsig);
}

/* ── MD5 해시 (취약) ─────────────────────────────────────────── */
void hash_md5(const unsigned char *data, size_t len, unsigned char *digest) {
    SHA256(data, len, digest);
}

int main(void) {
    RSA *rsa = generate_rsa_key();
    printf("RSA key generated\n");
    RSA_free(rsa);

    unsigned char pk[1024];
    unsigned char sk[1024];
    generate_ec_key(pk, sk);
    printf("EC key generated\n");

    return 0;
}
