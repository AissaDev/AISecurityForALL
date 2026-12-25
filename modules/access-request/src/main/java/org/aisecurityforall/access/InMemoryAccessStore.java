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
        AccessRequestEngine.GrantRepository {

    private final ConcurrentMap<String, AccessRequestEngine.ChallengeRecord> challenges =
            new ConcurrentHashMap<>();
    private final ConcurrentMap<String, AccessRequestEngine.AccessGrantRecord> grants =
            new ConcurrentHashMap<>();

    @Override
    public void saveChallenge(AccessRequestEngine.ChallengeRecord record) {
        challenges.put(record.tokenHash(), record);
    }

    @Override
    public Optional<AccessRequestEngine.ChallengeRecord> findChallengeByTokenHash(String tokenHash) {
        return Optional.ofNullable(challenges.get(tokenHash));
    }

    @Override
    public boolean consumeIfCurrent(String tokenHash, UUID challengeId, Instant now) {
        AtomicBoolean consumed = new AtomicBoolean(false);
        challenges.computeIfPresent(tokenHash, (key, current) -> {
            if (!current.challengeId().equals(challengeId)) {
                return current;
            }
            if (!current.expiresAt().isAfter(now)) {
                return null;
            }
            consumed.set(true);
            return null;
        });
        return consumed.get();
    }

    @Override
    public void revokeChallenge(String tokenHash) {
        challenges.remove(tokenHash);
    }

    @Override
    public void saveGrant(AccessRequestEngine.AccessGrantRecord record) {
        grants.put(record.tokenHash(), record);
    }

    @Override
    public Optional<AccessRequestEngine.AccessGrantRecord> findGrantByTokenHash(String tokenHash) {
        return Optional.ofNullable(grants.get(tokenHash));
    }

    @Override
    public void revokeGrant(String tokenHash) {
        grants.remove(tokenHash);
    }
}
