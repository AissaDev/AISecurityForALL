package org.aisecurityforall.demo;

import org.aisecurityforall.crypto.EnvelopeCrypto;
import org.springframework.stereotype.Component;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Map;

/**
 * Encrypted synthetic account data for the local demo. The DEK is ephemeral
 * and held only in this process; replace this key source with a KMS/HSM adapter
 * and durable encrypted storage before any non-demo deployment.
 */
@Component
public final class EncryptedAccountStore {
    private static final String ACCOUNT_ID = "DEMO-0001";
    private static final String CURRENCY = "EUR";
    private static final String BALANCE = "1250.75";
    private static final String CLASSIFICATION = "SYNTHETIC";
    private final SecretKey dataEncryptionKey;
    private final Map<String, EnvelopeCrypto.EncryptedPayload> records;

    public EncryptedAccountStore() {
        try {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(256);
            this.dataEncryptionKey = generator.generateKey();
            byte[] plaintext = serialize(new BalanceData(ACCOUNT_ID, CURRENCY,
                    new BigDecimal(BALANCE), CLASSIFICATION));
            this.records = Map.of(ACCOUNT_ID,
                    EnvelopeCrypto.encrypt(plaintext, dataEncryptionKey, associatedData(ACCOUNT_ID)));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Could not initialize the demo data encryption key", exception);
        }
    }

    public BalanceData decryptBalance(String accountId) {
        EnvelopeCrypto.EncryptedPayload payload = records.get(accountId);
        if (payload == null) throw new IllegalArgumentException("Unknown synthetic account");
        byte[] plaintext = EnvelopeCrypto.decrypt(payload, dataEncryptionKey, associatedData(accountId));
        return deserialize(plaintext);
    }

    byte[] ciphertextForTest(String accountId) {
        EnvelopeCrypto.EncryptedPayload payload = records.get(accountId);
        if (payload == null) throw new IllegalArgumentException("Unknown synthetic account");
        return payload.ciphertext();
    }

    private static byte[] associatedData(String accountId) {
        return ("tenant=demo|account=" + accountId + "|schema=1|classification=SYNTHETIC")
                .getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] serialize(BalanceData data) {
        String value = data.accountId() + "|" + data.currency() + "|"
                + data.balance().toPlainString() + "|" + data.dataClassification();
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static BalanceData deserialize(byte[] plaintext) {
        String[] parts = new String(plaintext, StandardCharsets.UTF_8).split("\\|", -1);
        if (parts.length != 4) throw new IllegalStateException("Encrypted demo record has an invalid format");
        return new BalanceData(parts[0], parts[1], new BigDecimal(parts[2]), parts[3]);
    }

    public record BalanceData(String accountId, String currency, BigDecimal balance, String dataClassification) { }
}
