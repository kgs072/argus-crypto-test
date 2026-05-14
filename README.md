# argus-crypto-test

Argus RedTeam PQC 스캐너 테스트용 샘플 저장소입니다.

양자 컴퓨터에 취약한 암호화 알고리즘(RSA, ECDSA, ECDH, MD5 등)을 의도적으로 포함하고 있습니다.

## 포함된 취약점

| 파일 | 언어 | 취약점 |
|------|------|--------|
| `java/src/com/example/CryptoService.java` | Java | RSA 암호화/서명, ECDSA, ECDH, MD5, DES |
| `python/crypto_utils.py` | Python | RSA 암호화/서명, ECDSA, MD5, SHA-1, DES |
| `c/crypto_ops.c` | C | RSA 키생성/암호화/서명, ECDSA, ECDH, MD5 |
| `go/crypto_service.go` | Go | RSA 서명, ECDSA, ECDH, MD5, SHA-1 |

> ⚠️ 이 코드는 보안 테스트 목적으로만 사용하세요.
