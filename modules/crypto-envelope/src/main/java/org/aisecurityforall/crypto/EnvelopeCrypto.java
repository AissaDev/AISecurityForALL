package org.aisecurityforall.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

/**
 * Minimal AES-GCM primitive for synthetic-data demonstrations.
 * The caller supplies a DEK obtained from a reviewed KMS/HSM integration.
 * This class does not generate, persist, wrap, rotate or manage keys.
 * It is not a production key-management implementation.
 */
public final class EnvelopeCrypto {
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int NONCE_LENGTH_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private EnvelopeCrypto() { }

    public static EncryptedPayload encrypt(byte[] plaintext, SecretKey dek, byte[] associatedData) {
        Objects.requireNonNull(plaintext, "plaintext must not be null");
        Objects.requireNonNull(dek, "dek must not be null");
        byte[] nonce = new byte[NONCE_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, dek, new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            if (associatedData != null && associatedData.length > 0) cipher.updateAAD(associatedData);
            return new EncryptedPayload(nonce, cipher.doFinal(plaintext));
        } catch (GeneralSecurityException exception) {
            throw new CryptoOperationException("Encryption failed", exception);
        }
    }

    public static byte[] decrypt(EncryptedPayload payload, SecretKey dek, byte[] associatedData) {
        Objects.requireNonNull(payload, "payload must not be null");
        Objects.requireNonNull(dek, "dek must not be null");
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, dek, new GCMParameterSpec(TAG_LENGTH_BITS, payload.nonce()));
            if (associatedData != null && associatedData.length > 0) cipher.updateAAD(associatedData);
            return cipher.doFinal(payload.ciphertext());
        } catch (GeneralSecurityException exception) {
            throw new CryptoOperationException("Decryption failed: payload could not be authenticated", exception);
        }
    }

    public record EncryptedPayload(byte[] nonce, byte[] ciphertext) {
        public EncryptedPayload {
            Objects.requireNonNull(nonce, "nonce must not be null");
            Objects.requireNonNull(ciphertext, "ciphertext must not be null");
            if (nonce.length != NONCE_LENGTH_BYTES) throw new IllegalArgumentException("AES-GCM nonce must be 12 bytes");
            if (ciphertext.length < TAG_LENGTH_BITS / 8) throw new IllegalArgumentException("Ciphertext is shorter than authentication tag");
            nonce = Arrays.copyOf(nonce, nonce.length);
            ciphertext = Arrays.copyOf(ciphertext, ciphertext.length);
        }
        @Override public byte[] nonce() { return Arrays.copyOf(nonce, nonce.length); }
        @Override public byte[] ciphertext() { return Arrays.copyOf(ciphertext, ciphertext.length); }
    }

    public static final class CryptoOperationException extends RuntimeException {
        public CryptoOperationException(String message, Throwable cause) { super(message, cause); }
    }
}