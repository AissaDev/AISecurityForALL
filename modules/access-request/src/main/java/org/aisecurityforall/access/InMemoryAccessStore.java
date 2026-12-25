package org.aisecurityforall.access;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Development/test adapter only. Replace with persistent, distributed and
 * independently protected stores before deploying multiple application nodes.
 */
public final class InMemoryAccessStore implements
        AccessRequestEngine.ChallengeRepository,
        AccessRequestEngine.GrantRepository,
        AccessRequestEngine.RequestRepository {

    private final ConcurrentMap<String, AccessRequestEngine.ChallengeRecord> challenges = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, AccessRequestEngine.AccessGrantRecord> grants = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, AccessRequestEngine.AccessRequestRecord> requests = new ConcurrentHashMap<>();

    @Override public void saveChallenge(AccessRequestEngine.ChallengeRecord record) {
        challenges.put(record.tokenHash(), record);
    }

    @Override public Optional<AccessRequestEngine.ChallengeRecord> findChallengeByTokenHash(String hash) {
        return Optional.ofNullable(challenges.get(hash));
    }

    @Override public boolean consumeIfCurrent(String hash, UUID challengeId, Instant now) {
        AtomicBoolean consumed = new AtomicBoolean(false);
        challenges.computeIfPresent(hash, (key, current) -> {
            if (!current.challengeId().equals(challengeId)) return current;
            if (!current.expiresAt().isAfter(now)) return null;
            consumed.set(true);
            return null;
        });
        return consumed.get();
    }

    @Override public void revokeChallenge(String hash) { challenges.remove(hash); }

    @Override public void saveGrant(AccessRequestEngine.AccessGrantRecord record) {
        grants.put(record.tokenHash(), record);
    }

    @Override public Optional<AccessRequestEngine.AccessGrantRecord> findGrantByTokenHash(String hash) {
        return Optional.ofNullable(grants.get(hash));
    }

    @Override public void revokeGrant(String hash) { grants.remove(hash); }

    @Override public void saveRequest(AccessRequestEngine.AccessRequestRecord record) {
        requests.put(record.requestHandleHash(), record);
    }

    @Override public Optional<AccessRequestEngine.AccessRequestRecord> findRequestByHandleHash(String hash) {
        return Optional.ofNullable(requests.get(hash));
    }

    @Override public boolean markApproved(String hash, AccessRequestEngine.AccessGrant grant, Instant now) {
        AtomicBoolean updated = new AtomicBoolean(false);
        requests.computeIfPresent(hash, (key, current) -> {
            if (!current.expiresAt().isAfter(now) || current.approvedGrant().isPresent()) return current;
            updated.set(true);
            return new AccessRequestEngine.AccessRequestRecord(
                    current.requestHandleHash(), current.sessionBinding(), current.createdAt(),
                    grant.expiresAt().isAfter(current.expiresAt()) ? grant.expiresAt() : current.expiresAt(),
                    Optional.of(grant));
        });
        return updated.get();
    }
}
