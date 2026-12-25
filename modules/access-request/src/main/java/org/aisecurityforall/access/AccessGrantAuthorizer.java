package org.aisecurityforall.access;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

/** Verifies short-lived grants bound to the original browser context and exact API scope. */
public final class AccessGrantAuthorizer {
    private final AccessRequestEngine.GrantRepository grants;
    private final Clock clock;

    public AccessGrantAuthorizer(AccessRequestEngine.GrantRepository grants, Clock clock) {
        this.grants = Objects.requireNonNull(grants, "grants");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Browser-facing authorization. The device credential was verified before
     * grant issuance and remains in the server-side record; JavaScript does not
     * need to submit that credential identifier again.
     */
    public boolean isAuthorizedForResource(
            String opaqueGrantToken, String sessionBinding, String audience, String resource, String action) {
        if (isBlank(opaqueGrantToken) || isBlank(sessionBinding)
                || isBlank(audience) || isBlank(resource) || isBlank(action)) {
            return false;
        }
        Optional<AccessRequestEngine.AccessGrantRecord> found =
                grants.findGrantByTokenHash(hash(opaqueGrantToken));
        if (found.isEmpty()) return false;
        AccessRequestEngine.AccessGrantRecord grant = found.get();
        return grant.expiresAt().isAfter(clock.instant())
                && constantTimeEquals(grant.sessionBinding(), sessionBinding)
                && grant.audience().equals(audience)
                && grant.resource().equals(resource)
                && grant.action().equals(action)
                && !isBlank(grant.deviceCredentialId());
    }

    public boolean isAuthorized(AuthorizationCheck check) {
        Objects.requireNonNull(check, "check");
        Optional<AccessRequestEngine.AccessGrantRecord> found =
                grants.findGrantByTokenHash(hash(check.opaqueGrantToken()));
        if (found.isEmpty()) return false;
        AccessRequestEngine.AccessGrantRecord grant = found.get();
        return isAuthorizedForResource(check.opaqueGrantToken(), check.sessionBinding(),
                check.audience(), check.resource(), check.action())
                && constantTimeEquals(grant.deviceCredentialId(), check.deviceCredentialId());
    }

    public void revoke(String opaqueGrantToken) {
        Objects.requireNonNull(opaqueGrantToken, "opaqueGrantToken");
        grants.revokeGrant(hash(opaqueGrantToken));
    }

    private static String hash(String token) {
        try {
            byte[] bytes = MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", impossible);
        }
    }

    private static boolean constantTimeEquals(String left, String right) {
        return MessageDigest.isEqual(left.getBytes(StandardCharsets.UTF_8), right.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    public record AuthorizationCheck(
            String opaqueGrantToken,
            String sessionBinding,
            String deviceCredentialId,
            String audience,
            String resource,
            String action) {
        public AuthorizationCheck {
            if (isBlank(opaqueGrantToken) || isBlank(sessionBinding)
                    || isBlank(deviceCredentialId) || isBlank(audience)
                    || isBlank(resource) || isBlank(action)) {
                throw new IllegalArgumentException("Authorization context fields must be non-blank");
            }
        }
    }
}
