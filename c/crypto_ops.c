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



RSA *generate_rsa_key(void) {
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_key_ex(rsa, 2048, e, NULL);
    BN_free(e);
    return rsa;
}

/* ── RSA 서명 (양자 취약) ────────────────────────────────────── */
/* RSA 서명 → ML-DSA-65 하이브리드 서명으로 대체 */
/* RSA* rsa 인자를 공개키, 비밀키로 분리 */

/* ── RSA 암호화 (양자 취약) ───────────────────────────────────── */
int encrypt_rsa(const unsigned char *plaintext, int plaintext_len,
                RSA *rsa, unsigned char *ciphertext) {
    return RSA_public_encrypt(plaintext_len, plaintext,
                              ciphertext, rsa, RSA_PKCS1_OAEP_PADDING);
}

/* ── RSA 서명 (양자 취약) ────────────────────────────────────── */
int sign_rsa(const unsigned char *msg, size_t msg_len,
             unsigned char *pk, unsigned char *sk, unsigned char *sig, unsigned int *siglen) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("RSA-2048", "ML-DSA-65");
    if (!hsig) { fprintf(stderr, "hsig 초기화 실패\n"); return -1; }

    if (pqc_hybrid_sig_sign(hsig, sig, (size_t*)siglen, msg, msg_len, sk) != PQC_OK) {
        pqc_hybrid_sig_free(hsig); return -1; }
    pqc_hybrid_sig_free(hsig);
    return 0;
}

/* ── ECDH 키교환 (양자 취약) ─────────────────────────────────── */
int ecdh_key_exchange(EC_KEY *local_key, const EC_POINT *peer_pub,
                      unsigned char *shared_secret) {
    return ECDH_compute_key(shared_secret, 32, peer_pub, local_key, NULL);
}

/* ── ECDSA 서명 (양자 취약) ──────────────────────────────────── */
/* ECDSA 서명 → ML-DSA-65 하이브리드 서명으로 대체 */
/* EC_KEY *key 인자를 공개키, 비밀키로 분리 */
/* ECDSA_SIG 구조체 반환 대신 서명 값을 인자로 받은 버퍼에 저장 */
int sign_ecdsa(const unsigned char *hash, int hash_len, unsigned char *pk, unsigned char *sk, unsigned char *sig_buf, size_t *siglen) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("ECDSA-P256", "ML-DSA-65");
    if (!hsig) { fprintf(stderr, "hsig 초기화 실패\n"); return -1; }

    if (pqc_hybrid_sig_sign(hsig, sig_buf, siglen, hash, hash_len, sk) != PQC_OK) {
        pqc_hybrid_sig_free(hsig); return -1; }
    
    pqc_hybrid_sig_free(hsig);
    return 0; 
}

/* ── EC 키 생성 (양자 취약) ──────────────────────────────────── */
/* EC 키 생성 → ML-DSA-65 키 생성으로 대체 */
void generate_ec_key(unsigned char *pk, unsigned char *sk) {
    pqc_hybrid_sig_t *hsig = pqc_hybrid_sig_new("ECDSA-P256", "ML-DSA-65");
    if (!hsig) { fprintf(stderr, "hsig 초기화 실패\n"); return; }

    if (pqc_hybrid_sig_keypair(hsig, pk, sk) != PQC_OK) {
        fprintf(stderr, "키 생성 실패\n");
    }
    pqc_hybrid_sig_free(hsig);
}

/* ── MD5 해시 (취약) ─────────────────────────────────────────── */
/* MD5 해시를 SHA256으로 대체 */
void hash_md5(const unsigned char *data, size_t len, unsigned char *digest) {
    SHA256(data, len, digest);
}

int main(void) {
    RSA *rsa = generate_rsa_key();
    printf("RSA key generated\n");
    RSA_free(rsa);


    return 0;
}
