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
pqc_hybrid_sig_t *generate_pqc_sig_key(void) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("Ed25519", "ML-DSA-65");
    if (!hsig) {
        fprintf(stderr, "hsig 초기화 실패\
        return NULL;
    }
    uint8_t *pk = malloc(hsig->length_public_key);
    uint8_t *sk = malloc(hsig->length_secret_key);

    if (!pk || !sk) {
        fprintf(stderr, "키 생성 실패: 메모리 할당 오류\
        free(pk); free(sk);
        pqc_hybrid_sig_free(hsig);
        return NULL;
    }

    if (pqc_hybrid_sig_keypair(hsig, pk, sk) != PQC_OK) {
        fprintf(stderr, "키쌍 생성 실패\
        free(pk); free(sk);
        pqc_hybrid_sig_free(hsig);
        return NULL;
    }
    free(pk);
    free(sk);
    return hsig;
}

/* ── RSA 암호화 (양자 취약) ───────────────────────────────────── */
int encrypt_rsa(const unsigned char *plaintext, int plaintext_len,
                RSA *rsa, unsigned char *ciphertext) {
    return RSA_public_encrypt(plaintext_len, plaintext,
                              ciphertext, rsa, RSA_PKCS1_OAEP_PADDING);
}

/* ── RSA 서명 (양자 취약) ────────────────────────────────────── */
int sign_pqc(const unsigned char *msg, size_t msg_len, pqc_hybrid_sig_t *hsig, unsigned char *sig_buf, size_t *siglen) {
    if (!hsig) {
        fprintf(stderr, "hsig 컨텍스트가 NULL입니다.\
        return -1;
    }

    if (!sig_buf || !siglen) {
        fprintf(stderr, "서명 버퍼 또는 길이 포인터가 NULL입니다.\
        return -1;
    }

    uint8_t *sk = malloc(hsig->length_secret_key);
    if (!sk) {
        fprintf(stderr, "개인 키 할당 실패\
        return -1;
    }

    if (pqc_hybrid_sig_keypair(hsig, NULL, sk) != PQC_OK) {
        fprintf(stderr, "키쌍 생성 실패\
        free(sk);
        return -1;
    }

    if (pqc_hybrid_sig_sign(hsig, sig_buf, siglen, msg, msg_len, sk) != PQC_OK) {
        fprintf(stderr, "서명 실패\
        free(sk);
        return -1;
    }

    free(sk);
    return 0;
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
