package com.example;

import java.security.*;
import java.security.spec.ECGenParameterSpec;

import java.util.Base64;
import io.pqc.HybridSignature;

/*
 * 취약한 암호화 코드 예시 — RSA / ECDSA / ECDH 사용
 * Argus RedTeam 테스트용 샘플
 */
public class CryptoService {

    // ── RSA 암호화 (양자 취약) ─────────────────────────────────────

    public byte[] encryptRSA(byte[] plaintext, byte[] pubKey) throws Exception {
        // Hybrid KEM이 아닌 대칭키 암호화로 대체하는 것이 좋습니다.
        throw new UnsupportedOperationException("RSA encryption should be replaced with symmetric encryption after key exchange.");
    }
}

    // ── RSA 서명 (양자 취약) ──────────────────────────────────────
    public byte[] signRSA(byte[] message, byte[] privateKey) throws Exception {
        // RSA 서명을 ML-DSA-65 하이브리드 서명으로 대체
        try (HybridSignature hsig = new HybridSignature("Ed25519", "ML-DSA-65")) {
            // 개인 키를 사용하여 서명 생성
            byte[] signature = hsig.sign(message, privateKey);  // sign(msg, sk)
            return signature;
        } catch (Exception e) {
            System.err.println("Exception during hybrid signature: " + e.getMessage());
            throw e;
        }
    }

    // ── ECDSA 서명 (양자 취약) ────────────────────────────────────
    public byte[] signECDSA(byte[] message, byte[] privateKey) throws Exception {
        // ECDSA 서명을 ML-DSA-65 하이브리드 서명으로 대체
        try (HybridSignature hsig = new HybridSignature("ECDSA-P256", "ML-DSA-65")) {
            // 개인 키를 사용하여 서명 생성
            byte[] signature = hsig.sign(message, privateKey); // sign(msg, sk)
            return signature;
        } catch (Exception e) {
            System.err.println("Exception during hybrid signature: " + e.getMessage());
            throw e;
        }
    }



    // ── ECDH 키교환 (양자 취약) ───────────────────────────────────
    public byte[] ecdhKeyAgreement(PublicKey peerPubKey) throws Exception {
        // Hybrid KEM으로 키 교환 구현
        // 이 부분은 KEM 방식으로 완전히 대체되어야 하며, ECDH를 직접 사용하지 않아야 합니다.
        throw new UnsupportedOperationException("ECDH key agreement must be replaced with Hybrid KEM.");
    }

    // ── MD5 해시 (취약) ───────────────────────────────────────────
    public String hashMD5(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(input.getBytes());
        return Base64.getEncoder().encodeToString(digest);
    }

    public String hashSHA256(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(input.getBytes());
        return Base64.getEncoder().encodeToString(digest);
    }

    // ── DES 암호화 (취약) ─────────────────────────────────────────    public byte[] encryptDES(byte[] data, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }
}
