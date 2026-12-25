package org.aisecurityforall.access;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;

/**
 * Policy-enforcement helper for a private API. The opaque grant is not
 * sufficient by itself: it is bound to the session, enrolled credential,
 * audience, resource and action.
 */
public final class AccessGrantAuthorizer {
    private final AccessRequestEngine.GrantRepository grants;
    private final Clock clock;

    public AccessGrantAuthorizer(AccessRequestEngine.GrantRepository grants, Clock clock) {
        this.grants = Objects.requireNonNull(grants, "grants");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public boolean isAuthorized(AuthorizationCheck check) {
        Objects.requireNonNull(check, "check");
        Optional<AccessRequestEngine.AccessGrantRecord> found =
                grants.findGrantByTokenHash(hash(check.opaqueGrantToken()));
        if (found.isEmpty()) {
            return false;
        }

        AccessRequestEngine.AccessGrantRecord grant = found.get();
        Instant now = clock.instant();
        return grant.expiresAt().isAfter(now)
                && grant.sessionBinding().equals(check.sessionBinding())
                && grant.deviceCredentialId().equals(check.deviceCredentialId())
                && grant.audience().equals(check.audience())
                && grant.resource().equals(check.resource())
                && grant.action().equals(check.action());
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

    public record AuthorizationCheck(
            String opaqueGrantToken,
            String sessionBinding,
            String deviceCredentialId,
            String audience,
            String resource,
            String action) {
        public AuthorizationCheck {
            if (opaqueGrantToken == null || opaqueGrantToken.isBlank()
                    || sessionBinding == null || sessionBinding.isBlank()
                    || deviceCredentialId == null || deviceCredentialId.isBlank()
                    || audience == null || audience.isBlank()
                    || resource == null || resource.isBlank()
                    || action == null || action.isBlank()) {
                throw new IllegalArgumentException("Authorization context fields must be non-blank");
            }
        }
    }
}
