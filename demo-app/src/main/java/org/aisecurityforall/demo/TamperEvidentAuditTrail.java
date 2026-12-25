package org.aisecurityforall.demo;

import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** In-memory tamper-evident hash chain; production must use independent append-only storage. */
@Component
public final class TamperEvidentAuditTrail {
    private static final String GENESIS = "GENESIS";
    private final Clock clock;
    private final List<AuditEvent> events = new ArrayList<>();
    private String lastHash = GENESIS;

    public TamperEvidentAuditTrail(Clock clock) { this.clock = clock; }

    public synchronized AuditEvent append(String eventType, String subjectRef,
                                           String resource, String action, String outcome) {
        requireValue(eventType, "eventType");
        requireValue(subjectRef, "subjectRef");
        requireValue(resource, "resource");
        requireValue(action, "action");
        requireValue(outcome, "outcome");

        long sequence = events.size() + 1L;
        Instant timestamp = clock.instant();
        String entryHash = hash(canonical(sequence, timestamp, eventType, subjectRef,
                resource, action, outcome, lastHash));
        AuditEvent event = new AuditEvent(sequence, timestamp, eventType, subjectRef,
                resource, action, outcome, lastHash, entryHash);
        events.add(event);
        lastHash = entryHash;
        return event;
    }

    public synchronized List<AuditEvent> snapshot() { return List.copyOf(events); }

    public synchronized boolean verifyIntegrity() {
        String previous = GENESIS;
        long expectedSequence = 1L;
        for (AuditEvent event : events) {
            if (event.sequence() != expectedSequence || !previous.equals(event.previousHash())) return false;
            String expectedHash = hash(canonical(event.sequence(), event.timestamp(),
                    event.eventType(), event.subjectRef(), event.resource(),
                    event.action(), event.outcome(), previous));
            if (!MessageDigest.isEqual(expectedHash.getBytes(StandardCharsets.UTF_8),
                    event.entryHash().getBytes(StandardCharsets.UTF_8))) return false;
            previous = event.entryHash();
            expectedSequence++;
        }
        return true;
    }

    private static String canonical(long sequence, Instant timestamp, String type, String subject,
                                    String resource, String action, String outcome, String previousHash) {
        return sequence + "|" + timestamp + "|" + encode(type) + "|" + encode(subject) + "|"
                + encode(resource) + "|" + encode(action) + "|" + encode(outcome) + "|" + previousHash;
    }

    private static String encode(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String hash(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", impossible);
        }
    }

    private static void requireValue(String value, String name) {
        if (value == null || value.isBlank() || value.length() > 200) {
            throw new IllegalArgumentException(name + " must be non-blank and at most 200 characters");
        }
    }

    public record AuditEvent(long sequence, Instant timestamp, String eventType, String subjectRef,
                             String resource, String action, String outcome,
                             String previousHash, String entryHash) { }
}
