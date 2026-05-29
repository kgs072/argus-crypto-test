// 취약한 암호화 코드 예시 — RSA / ECDSA / ECDH 사용 (Go)
// Argus RedTeam 테스트용 샘플
package main

import (
	"fmt"
	"pqc_unified"

	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha1"

	"github.com/PhilippFitzner/go-pqc/pqc"
)

// GenerateRSAKey RSA 키쌍 생성 (양자 취약)
func GenerateRSAKey() ([]byte, []byte, error) {
    hsig := pqc.NewHybridSignature("RSA-2048", "ML-DSA-65")
    defer hsig.Destroy()
    pk, sk, err := hsig.Keypair()
    if err != nil {
        return nil, nil, err
    }
    return pk, sk, nil
}

// SignRSA RSA 서명 (양자 취약)
func SignRSA(message []byte, pk []byte, sk []byte) ([]byte, error) {
    hash := sha256.Sum256(message)
    hsig := pqc.NewHybridSignature("RSA-2048", "ML-DSA-65")
    defer hsig.Destroy()
    sig, err := hsig.Sign(hash[:], sk)
    if err != nil {
        return nil, err
    }
    return sig, nil
}

// GenerateECDSAKey ECDSA 키쌍 생성 (양자 취약) -> ML-DSA-65로 대체
func GenerateECDSAKey() (pqc_unified.PubKey, pqc_unified.PrivKey, error) {
	hsig, err := pqc_unified.NewHybridSignature("ECDSA-P256", "ML-DSA-65")
	if err != nil {
		return nil, nil, err
	}
	pk, sk, err := hsig.GenerateKeypair()
	if err != nil {
		return nil, nil, err
	}
	return pk, sk, nil
func GenerateECDSAKey() ([]byte, []byte, error) {
    hsig := pqc.NewHybridSignature("ECDSA-P256", "ML-DSA-65")
    defer hsig.Destroy()
    pk, sk, err := hsig.Keypair()
    if err != nil {
        return nil, nil, err
    }
    return pk, sk, nil
}

// SignECDSA ECDSA 서명 (양자 취약)

func SignECDSA(message []byte, sk pqc_unified.PrivKey) ([]byte, error) {
func SignECDSA(message []byte, pk []byte, sk []byte) ([]byte, error) {
    hash := sha256.Sum256(message)
    hsig := pqc.NewHybridSignature("ECDSA-P256", "ML-DSA-65")
    defer hsig.Destroy()
    sig, err := hsig.Sign(hash[:], sk)
    if err != nil {
        return nil, err
    }
    return sig, nil
}

// ECDHKeyExchange ECDH 키교환 (양자 취약)func ECDHKeyExchange(peerPubKey *ecdh.PublicKey) ([]byte, error) {
	privKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return privKey.ECDH(peerPubKey)
}

// HashMD5 MD5 해시 (취약)
func HashMD5(data []byte) []byte {
	h := sha256.New()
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
	// RSA
	pkRSA, skRSA, err := GenerateRSAKey()
	if err != nil {
		panic(err)
	}
	sigRSA, err := SignRSA([]byte("hello world"), pkRSA, skRSA)
	if err != nil {
		panic(err)
	}
	fmt.Printf("RSA sig: %d bytes\n", len(sigRSA))

	// ECDSA
	ecKeyPk, ecKeySk, err := GenerateECDSAKey()
	if err != nil {
		panic(err)
	}
	ecSig, err := SignECDSA([]byte("hello world"), ecKeyPk, ecKeySk)
	if err != nil {
		panic(err)
	}
	fmt.Printf("ECDSA sig: %d bytes\n", len(ecSig))

	ecKey, err := GenerateECDSAKey()
	if err != nil {
		panic(err)
	}
	//ecSig, err := SignECDSA([]byte("hello world"), ecKey)
	if err != nil {
		panic(err)
	}	fmt.Printf("ECDSA sig: %d bytes\n", len(ecSig))
}
