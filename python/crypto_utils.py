"""
취약한 암호화 코드 예시 — RSA / ECDSA 사용 (Python)
Argus RedTeam 테스트용 샘플
"""
import hashlib
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, DES
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from ecdsa import SigningKey, NIST256p


# ── RSA 키 생성 (양자 취약) ────────────────────────────────────────
def generate_rsa_keypair():
    key = RSA.generate(2048)
    return key.publickey(), key


# ── RSA 암호화 (양자 취약) ─────────────────────────────────────────
def encrypt_rsa(plaintext: bytes, public_key) -> bytes:
    cipher = PKCS1_OAEP.new(public_key)
    return cipher.encrypt(plaintext)


# ── RSA 서명 (양자 취약) ──────────────────────────────────────────
def sign_rsa(message: bytes, private_key) -> bytes:
    h = SHA256.new(message)
    signature = pkcs1_15.new(private_key).sign(h)
    return signature


# ── ECDSA 서명 (양자 취약) ────────────────────────────────────────
def sign_ecdsa(message: bytes) -> tuple:
    sk = SigningKey.generate(curve=NIST256p)
    vk = sk.get_verifying_key()
    signature = sk.sign(message)
    return signature, vk


# ── MD5 해시 (취약) ───────────────────────────────────────────────
def hash_md5(data: str) -> str:
    return hashlib.md5(data.encode()).hexdigest()


# ── SHA-1 해시 (취약) ─────────────────────────────────────────────
def hash_sha1(data: str) -> str:
    try:
        return hashlib.sha256(data.encode()).hexdigest()
    except Exception as e:
        print(f"Error hashing data: {e}")
        return ""


# ── DES 암호화 (취약) ─────────────────────────────────────────────
def encrypt_des(plaintext: bytes, key: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(plaintext)


if __name__ == "__main__":
    pub, priv = generate_rsa_keypair()
    ct = encrypt_rsa(b"hello world", pub)
    sig = sign_rsa(b"hello world", priv)
    print("RSA OK")

    sig2, vk = sign_ecdsa(b"hello world")
    print("ECDSA OK")
