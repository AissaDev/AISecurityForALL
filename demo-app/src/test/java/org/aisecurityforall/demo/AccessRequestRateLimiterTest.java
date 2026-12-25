package org.aisecurityforall.demo;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;

import static org.junit.jupiter.api.Assertions.*;

class AccessRequestRateLimiterTest {
    @Test
    void limitsRequestsBySourceAndResetsAfterTheWindow() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-25T12:00:00Z"));
        var limiter = new AccessRequestRateLimiter(clock, new byte[32], 3, Duration.ofMinutes(1));

        assertTrue(limiter.tryAcquire("192.0.2.10"));
        assertTrue(limiter.tryAcquire("192.0.2.10"));
        assertTrue(limiter.tryAcquire("192.0.2.10"));
        assertFalse(limiter.tryAcquire("192.0.2.10"));
        assertTrue(limiter.tryAcquire("192.0.2.11"));

        clock.advance(Duration.ofSeconds(61));
        assertTrue(limiter.tryAcquire("192.0.2.10"));
    }

    private static final class MutableClock extends Clock {
        private Instant current;
        private MutableClock(Instant current) { this.current = current; }
        void advance(Duration duration) { current = current.plus(duration); }
        @Override public ZoneId getZone() { return ZoneId.of("UTC"); }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return current; }
    }
}
