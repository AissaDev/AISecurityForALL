package org.aisecurityforall.demo;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;

import static org.junit.jupiter.api.Assertions.*;

class DemoWebAuthnAdapterTest {
    @Test
    void startsPasskeyEnrollmentOnlyForThePreEnrolledIdentity() {
        DemoIdentityDirectory identities = new DemoIdentityDirectory();
        DemoCredentialRepository credentials = new DemoCredentialRepository(identities);
        DemoWebAuthnAdapter adapter = new DemoWebAuthnAdapter(
                identities, credentials, "localhost", "AISecurityForALL Demo",
                "http://localhost:8080", Clock.systemUTC());

        var start = adapter.startEnrollment(DemoIdentityDirectory.CUSTOMER_HANDLE);
        assertNotNull(start.requestId());
        assertTrue(start.publicKeyOptionsJson().contains("challenge"));
        assertFalse(start.requestId().isBlank());

        assertThrows(IllegalArgumentException.class,
                () -> adapter.startEnrollment("UNKNOWN-IDENTITY"));
    }

    @Test
    void rejectsExpiredPasskeyEnrollmentRequests() {
        DemoIdentityDirectory identities = new DemoIdentityDirectory();
        DemoCredentialRepository credentials = new DemoCredentialRepository(identities);
        MutableClock clock = new MutableClock(Instant.parse("2026-12-25T12:00:00Z"));
        DemoWebAuthnAdapter adapter = new DemoWebAuthnAdapter(
                identities, credentials, "localhost", "AISecurityForALL Demo",
                "http://localhost:8080", clock);

        var start = adapter.startEnrollment(DemoIdentityDirectory.CUSTOMER_HANDLE);
        clock.advance(Duration.ofMinutes(6));

        assertThrows(IllegalArgumentException.class,
                () -> adapter.finishEnrollment(start.requestId(), "{}"));
    }

    private static final class MutableClock extends Clock {
        private Instant current;

        private MutableClock(Instant current) { this.current = current; }
        private void advance(Duration duration) { current = current.plus(duration); }

        @Override public ZoneId getZone() { return ZoneId.of("UTC"); }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return current; }
    }
}
