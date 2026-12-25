package org.aisecurityforall.demo;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Local in-memory rate limiter for access-request initiation. Source addresses
 * are salted and hashed before being used as keys; they are never logged.
 * Production should enforce distributed throttling at the edge as well.
 */
@Component
public final class AccessRequestRateLimiter {
    private static final int DEFAULT_MAX_REQUESTS = 5;
    private static final Duration DEFAULT_WINDOW = Duration.ofMinutes(1);

    private final Clock clock;
    private final byte[] salt;
    private final int maximumRequests;
    private final Duration window;
    private final ConcurrentMap<String, WindowState> states = new ConcurrentHashMap<>();

    @Autowired
    public AccessRequestRateLimiter(Clock clock) {
        this(clock, randomSalt(), DEFAULT_MAX_REQUESTS, DEFAULT_WINDOW);
    }

    AccessRequestRateLimiter(Clock clock, byte[] salt, int maximumRequests, Duration window) {
        this.clock = clock;
        this.salt = salt.clone();
        if (maximumRequests < 1) throw new IllegalArgumentException("maximumRequests must be positive");
        if (window.isNegative() || window.isZero()) throw new IllegalArgumentException("window must be positive");
        this.maximumRequests = maximumRequests;
        this.window = window;
    }

    public boolean tryAcquire(String sourceAddress) {
        if (sourceAddress == null || sourceAddress.isBlank()) return false;
        String key = sourceKey(sourceAddress);
        Instant now = clock.instant();
        AtomicBoolean accepted = new AtomicBoolean(false);
        states.compute(key, (ignored, current) -> {
            if (current == null || !current.startedAt().plus(window).isAfter(now)) {
                accepted.set(true);
                return new WindowState(now, 1);
            }
            if (current.count() >= maximumRequests) {
                return current;
            }
            accepted.set(true);
            return new WindowState(current.startedAt(), current.count() + 1);
        });
        if (states.size() > 10_000) {
            states.entrySet().removeIf(entry -> !entry.getValue().startedAt().plus(window).isAfter(now));
        }
        return accepted.get();
    }

    private String sourceKey(String sourceAddress) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(salt);
            digest.update((byte) 0);
            digest.update(sourceAddress.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest.digest());
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", impossible);
        }
    }

    private static byte[] randomSalt() {
        byte[] value = new byte[32];
        new SecureRandom().nextBytes(value);
        return value;
    }

    private record WindowState(Instant startedAt, int count) { }
}
