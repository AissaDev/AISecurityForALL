package org.aisecurityforall.demo;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.*;

class TamperEvidentAuditTrailTest {
    @Test
    void appendsEventsToAnOrderedVerifiableHashChain() {
        var clock = Clock.fixed(Instant.parse("2026-12-25T12:00:00Z"), ZoneOffset.UTC);
        var trail = new TamperEvidentAuditTrail(clock);
        var first = trail.append("ACCESS_REQUEST", "browser-session", "account:DEMO-0001", "balance:read", "ACCEPTED");
        var second = trail.append("BANK_DATA_READ", "demo-customer-001", "account:DEMO-0001", "balance:read", "ALLOWED");

        assertEquals(1L, first.sequence());
        assertEquals(first.entryHash(), second.previousHash());
        assertTrue(trail.verifyIntegrity());
        assertEquals(2, trail.snapshot().size());
        assertThrows(UnsupportedOperationException.class, () -> trail.snapshot().clear());
    }
}
