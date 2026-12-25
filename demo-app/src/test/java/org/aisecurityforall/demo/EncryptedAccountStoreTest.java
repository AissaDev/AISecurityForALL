package org.aisecurityforall.demo;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class EncryptedAccountStoreTest {
    @Test
    void syntheticBalanceIsEncryptedAtRestAndDecryptsToExpectedValue() {
        EncryptedAccountStore store = new EncryptedAccountStore();
        String ciphertext = new String(store.ciphertextForTest("DEMO-0001"), StandardCharsets.ISO_8859_1);
        assertFalse(ciphertext.contains("1250.75"));

        var balance = store.decryptBalance("DEMO-0001");
        assertEquals("DEMO-0001", balance.accountId());
        assertEquals("EUR", balance.currency());
        assertEquals("1250.75", balance.balance().toPlainString());
        assertEquals("SYNTHETIC", balance.dataClassification());
    }

    @Test
    void unknownAccountIsNotReturned() {
        EncryptedAccountStore store = new EncryptedAccountStore();
        assertThrows(IllegalArgumentException.class, () -> store.decryptBalance("DEMO-OTHER"));
    }
}
