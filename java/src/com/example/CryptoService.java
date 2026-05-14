package com.example;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.*;
import java.util.Base64;

/**
 * 취약한 암호화 코드 예시 — RSA / ECDSA / ECDH 사용
 * Argus RedTeam 테스트용 샘플
 */
public class CryptoService {

    // ── RSA 암호화 (양자 취약) ─────────────────────────────────────
    public byte[] encryptRSA(byte[] plaintext, PublicKey pubKey) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, pubKey);
        return cipher.doFinal(plaintext);
    }

    // ── RSA 서명 (양자 취약) ──────────────────────────────────────
    public byte[] signRSA(byte[] message, PrivateKey privateKey) throws Exception {
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(privateKey);
        signer.update(message);
        return signer.sign();
    }

    // ── ECDSA 서명 (양자 취약) ────────────────────────────────────
    public byte[] signECDSA(byte[] message) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();

        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(message);
        return signer.sign();
    }

    // ── ECDH 키교환 (양자 취약) ───────────────────────────────────
    public byte[] ecdhKeyAgreement(PublicKey peerPubKey) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kp.getPrivate());
        ka.doPhase(peerPubKey, true);
        return ka.generateSecret();
    }

    // ── MD5 해시 (취약) ───────────────────────────────────────────
    public String hashMD5(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(input.getBytes());
        return Base64.getEncoder().encodeToString(digest);
    }

    // ── DES 암호화 (취약) ─────────────────────────────────────────
    public byte[] encryptDES(byte[] data, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }
}
