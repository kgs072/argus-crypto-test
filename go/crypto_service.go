// 취약한 암호화 코드 예시 — RSA / ECDSA / ECDH 사용 (Go)
// Argus RedTeam 테스트용 샘플
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha1"
	"fmt"
)

// GenerateRSAKey RSA 키쌍 생성 (양자 취약)
func GenerateRSAKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

// SignRSA RSA 서명 (양자 취약)
func SignRSA(message []byte, key *rsa.PrivateKey) ([]byte, error) {
	hash := sha256.Sum256(message)
	return rsa.SignPKCS1v15(rand.Reader, key, 0, hash[:])
}

// GenerateECDSAKey ECDSA 키쌍 생성 (양자 취약) -> Ed25519 + ML-DSA-65 하이브리드 키로 대체
func GenerateECDSAKey() ([]byte, []byte, error) {
	hsig, err := pqc.NewHybridSignature("Ed25519", "ML-DSA-65")
	if err != nil {
		return nil, nil, fmt.Errorf("HybridSignature 초기화 실패: %w", err)
	}
	defer hsig.Clean()

	pk, sk, err := hsig.GenerateKeypair()
	if err != nil {
		return nil, nil, fmt.Errorf("키쌍 생성 실패: %w", err)
	}

	return pk, sk, nil
}

// GenerateECDSAKey ECDSA 키쌍 생성 (양자 취약)
// SignECDSA ECDSA 서명 (양자 취약) -> Ed25519 + ML-DSA-65 하이브리드 서명으로 대체
func SignECDSA(message []byte, sk []byte) ([]byte, error) {
	hsig, err := pqc.NewHybridSignature("Ed25519", "ML-DSA-65")
	if err != nil {
		return nil, fmt.Errorf("HybridSignature 초기화 실패: %w", err)
	}
	defer hsig.Clean()

	signature, err := hsig.Sign(message, sk)
	if err != nil {
		return nil, fmt.Errorf("서명 생성 실패: %w", err)
	}

	return signature, nil
}

// SignECDSA ECDSA 서명 (양자 취약)
// ECDHKeyExchange ECDH 키교환 (양자 취약)

// ECDHKeyExchange ECDH 키교환 (양자 취약)
func ECDHKeyExchange(peerPubKey *ecdh.PublicKey) ([]byte, error) {	privKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return privKey.ECDH(peerPubKey)
}

// HashMD5 MD5 해시 (취약)
func HashMD5(data []byte) []byte {
	h := md5.New()
	h.Write(data)
	return h.Sum(nil)
}

// HashSHA1 SHA-1 해시 (취약)
func HashSHA1(data []byte) []byte {
	h := sha1.New()
	h.Write(data)
	return h.Sum(nil)
}

func main() {
	key, err := GenerateRSAKey()
	if err != nil {
		panic(err)
	}
	sig, err := SignRSA([]byte("hello world"), key)
	if err != nil {
		panic(err)
	}
	fmt.Printf("RSA sig: %d bytes\n", len(sig))

	ecKey, err := GenerateECDSAKey()
	if err != nil {
		panic(err)
	}
	ecSig, err := SignECDSA([]byte("hello world"), ecKey)
	if err != nil {
		panic(err)
	}
	fmt.Printf("ECDSA sig: %d bytes\n", len(ecSig))
}
