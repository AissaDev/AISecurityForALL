package org.aisecurityforall.crypto;

import org.junit.jupiter.api.Test;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.*;

class EnvelopeCryptoTest {
    private SecretKey newAes256Key() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }
    @Test void encryptsAndDecryptsPlaintext() throws Exception {
        SecretKey key = newAes256Key();
        byte[] plain = "synthetic-balance=125.50".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "tenant=demo;record=account-001;version=1".getBytes(StandardCharsets.UTF_8);
        var payload = EnvelopeCrypto.encrypt(plain, key, aad);
        assertArrayEquals(plain, EnvelopeCrypto.decrypt(payload, key, aad));
        assertFalse(Arrays.equals(plain, payload.ciphertext()));
    }
    @Test void usesUniqueNonces() throws Exception {
        SecretKey key = newAes256Key();
        byte[] plain = "same synthetic value".getBytes(StandardCharsets.UTF_8);
        var a = EnvelopeCrypto.encrypt(plain, key, null);
        var b = EnvelopeCrypto.encrypt(plain, key, null);
        assertFalse(Arrays.equals(a.nonce(), b.nonce()));
        assertFalse(Arrays.equals(a.ciphertext(), b.ciphertext()));
    }
    @Test void rejectsTamperedCiphertext() throws Exception {
        SecretKey key = newAes256Key();
        var value = EnvelopeCrypto.encrypt("private".getBytes(StandardCharsets.UTF_8), key, null);
        byte[] bytes = value.ciphertext(); bytes[0] ^= 1;
        var corrupted = new EnvelopeCrypto.EncryptedPayload(value.nonce(), bytes);
        assertThrows(EnvelopeCrypto.CryptoOperationException.class, () -> EnvelopeCrypto.decrypt(corrupted, key, null));
    }
    @Test void rejectsWrongAssociatedData() throws Exception {
        SecretKey key = newAes256Key();
        var value = EnvelopeCrypto.encrypt("private".getBytes(StandardCharsets.UTF_8), key, "record=A".getBytes(StandardCharsets.UTF_8));
        assertThrows(EnvelopeCrypto.CryptoOperationException.class, () -> EnvelopeCrypto.decrypt(value, key, "record=B".getBytes(StandardCharsets.UTF_8)));
    }
}