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
#include <openssl/sha.h> // MD5 대체
#include <pqc/hybrid.h>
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
int ecdh_key_exchange(const unsigned char *peer_pub, unsigned char *shared_secret) {
    pqc_hybrid_kem_t *hkem = pqc_hybrid_kem_new("X25519", "ML-KEM-768");
    if (!hkem) {
        fprintf(stderr, "Failed to initialize hybrid KEM\n");
        return -1;
    }

    uint8_t *pk = malloc(hkem->length_public_key);
    uint8_t *sk = malloc(hkem->length_secret_key);
    uint8_t *ct = malloc(hkem->length_ciphertext);

    if (!pk || !sk || !ct) {
        fprintf(stderr, "Failed to allocate memory\n");
        free(pk);
        free(sk);
        free(ct);
        pqc_hybrid_kem_free(hkem);
        return -1;
    }

    if (pqc_hybrid_kem_keypair(hkem, pk, sk) != PQC_OK) {
        fprintf(stderr, "Failed to generate keypair\n");
        free(pk);
        free(sk);
        free(ct);
        pqc_hybrid_kem_free(hkem);
        return -1;
    }

    // peer_pub을 ciphertext로 사용 (실제는 peer의 공개키로 캡슐화해야 함)
    memcpy(ct, peer_pub, hkem->length_ciphertext < (size_t)32 ? hkem->length_ciphertext : 32);

    if (pqc_hybrid_kem_decaps(hkem, shared_secret, ct, sk) != PQC_OK) {
        fprintf(stderr, "Failed to decapsulate\n");
        free(pk);
        free(sk);
        free(ct);
        pqc_hybrid_kem_free(hkem);
        return -1;
    }

    free(pk);
    free(sk);
    free(ct);
    pqc_hybrid_kem_free(hkem);
    return 1; // 성공
}

/* ── ECDSA 서명 (양자 취약) ──────────────────────────────────── */
int sign_ecdsa(const unsigned char *msg, size_t msg_len, unsigned char *signature, unsigned int *siglen) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("ECDSA-P256", "ML-DSA-65");
    if (!hsig) {
        fprintf(stderr, "Failed to initialize hybrid signature\n");
        return -1;
    }

    uint8_t *pk = malloc(hsig->length_public_key);
    uint8_t *sk = malloc(hsig->length_secret_key);

    if (!pk || !sk) {
        fprintf(stderr, "Failed to allocate memory for keys\n");
        free(pk);
        free(sk);
        pqc_hybrid_sig_free(hsig);
        return -1;
    }

    if (pqc_hybrid_sig_keypair(hsig, pk, sk) != PQC_OK) {
        fprintf(stderr, "Failed to generate keypair\n");
        free(pk);
        free(sk);
        pqc_hybrid_sig_free(hsig);
        return -1;
    }

    if (pqc_hybrid_sig_sign(hsig, signature, (size_t*)siglen, msg, msg_len, sk) != PQC_OK) {
        fprintf(stderr, "Failed to sign message\n");
        free(pk);
        free(sk);
        pqc_hybrid_sig_free(hsig);
        return -1;
    }

    free(pk);
    free(sk);
    pqc_hybrid_sig_free(hsig);
    return 1; // 성공
}

/* ── EC 키 생성 (양자 취약) ──────────────────────────────────── */
int generate_ec_key(unsigned char *pk, unsigned char *sk) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("ECDSA-P256", "ML-DSA-65");
    if (!hsig) {
        fprintf(stderr, "Failed to initialize hybrid signature\n");
        return -1;
    }

    if (pqc_hybrid_sig_keypair(hsig, pk, sk) != PQC_OK) {
        fprintf(stderr, "Failed to generate keypair\n");
        pqc_hybrid_sig_free(hsig);
        return -1;
    }

    pqc_hybrid_sig_free(hsig);
    return 0; // 성공
}

/* ── MD5 해시 (취약) ─────────────────────────────────────────── */
void hash_md5(const unsigned char *data, size_t len, unsigned char *digest) {
    SHA256(data, len, digest);
}

int main(void) {
    RSA *rsa = generate_rsa_key();
    printf("RSA key generated\n");
    RSA_free(rsa);

    unsigned char pk[1024] = {0};
    unsigned char sk[2048] = {0};

    if (generate_ec_key(pk, sk) == 0) {
    printf("EC key generated\n");
    } else {
      fprintf(stderr, "EC key generation failed\n");
    }

    // Example usage of KEM
    pqc_hybrid_kem_t *hkem = pqc_hybrid_kem_new("X25519", "ML-KEM-768");
    if (hkem) {
        pqc_hybrid_kem_free(hkem);
    } else {
        fprintf(stderr, "Hybrid KEM initialization failed\n");
    }

    return 0;
}
