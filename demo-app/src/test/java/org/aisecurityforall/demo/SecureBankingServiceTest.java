package org.aisecurityforall.demo;

import org.aisecurityforall.access.AccessGrantAuthorizer;
import org.aisecurityforall.access.InMemoryAccessStore;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class SecureBankingServiceTest {
    private static final Instant NOW = Instant.parse("2026-12-25T12:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, java.time.ZoneOffset.UTC);

    @Test
    void refusesDirectDataAccessWithoutGrantAndAuditsTheDenial() {
        var store = new InMemoryAccessStore();
        var audit = new TamperEvidentAuditTrail(CLOCK);
        var service = new SecureBankingService(new AccessGrantAuthorizer(store, CLOCK),
                new EncryptedAccountStore(), audit);

        assertThrows(SecureBankingService.AccessDeniedException.class,
                () -> service.readBalance("DEMO-0001", null));
        assertEquals("DENIED", audit.snapshot().getFirst().outcome());
        assertTrue(audit.verifyIntegrity());
    }

    @Test
    void decryptsOnlyAfterAValidGrantForTheExactAccountAndAction() throws Exception {
        var store = new InMemoryAccessStore();
        var audit = new TamperEvidentAuditTrail(CLOCK);
        String token = "synthetic-opaque-grant-token";
        store.saveGrant(new org.aisecurityforall.access.AccessRequestEngine.AccessGrantRecord(
                hash(token), "demo-customer-001", "browser-session", "credential-001",
                "banking-api", "account:DEMO-0001", "balance:read",
                NOW, NOW.plus(Duration.ofMinutes(2))));

        var service = new SecureBankingService(new AccessGrantAuthorizer(store, CLOCK),
                new EncryptedAccountStore(), audit);
        var check = new AccessGrantAuthorizer.AuthorizationCheck(
                token, "browser-session", "credential-001",
                "banking-api", "account:DEMO-0001", "balance:read");

        var balance = service.readBalance("DEMO-0001", check);
        assertEquals("1250.75", balance.balance().toPlainString());
        assertEquals("ALLOWED", audit.snapshot().getFirst().outcome());

        var wrongScope = new AccessGrantAuthorizer.AuthorizationCheck(
                token, "browser-session", "credential-001",
                "banking-api", "account:DEMO-0002", "balance:read");
        assertThrows(SecureBankingService.AccessDeniedException.class,
                () -> service.readBalance("DEMO-0001", wrongScope));
        assertEquals("DENIED", audit.snapshot().getLast().outcome());
        assertTrue(audit.verifyIntegrity());
    }

    private static String hash(String value) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }
}
