package org.aisecurityforall.access;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Domain engine for pre-enrolled, request-based access.
 *
 * <p>This module deliberately does not implement WebAuthn itself. A production
 * adapter must verify the complete WebAuthn assertion (challenge, origin,
 * RP ID hash, signature, user presence/verification and credential status)
 * with a maintained, reviewed library.</p>
 *
 * <p>The public request response is identical for unknown, blocked and
 * eligible identities. The notification adapter must enqueue delivery
 * asynchronously and must never put the challenge in a URL, email link,
 * application log or analytics event.</p>
 */
public final class AccessRequestEngine {
    public static final String PUBLIC_RESPONSE_MESSAGE =
            "If the supplied identity is eligible and has an enrolled device, an approval request will be sent.";

    private static final int RANDOM_TOKEN_BYTES = 32;

    private final IdentityDirectory identities;
    private final ChallengeRepository challenges;
    private final GrantRepository grants;
    private final NotificationPort notifications;
    private final WebAuthnAssertionVerifier assertionVerifier;
    private final AccessPolicy policy;
    private final Clock clock;
    private final SecureRandom secureRandom;
    private final Duration challengeTtl;
    private final Duration grantTtl;

    public AccessRequestEngine(
            IdentityDirectory identities,
            ChallengeRepository challenges,
            GrantRepository grants,
            NotificationPort notifications,
            WebAuthnAssertionVerifier assertionVerifier,
            AccessPolicy policy,
            Clock clock,
            SecureRandom secureRandom,
            Duration challengeTtl,
            Duration grantTtl) {
        this.identities = Objects.requireNonNull(identities, "identities");
        this.challenges = Objects.requireNonNull(challenges, "challenges");
        this.grants = Objects.requireNonNull(grants, "grants");
        this.notifications = Objects.requireNonNull(notifications, "notifications");
        this.assertionVerifier = Objects.requireNonNull(assertionVerifier, "assertionVerifier");
        this.policy = Objects.requireNonNull(policy, "policy");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom");
        this.challengeTtl = requirePositive(challengeTtl, "challengeTtl");
        this.grantTtl = requirePositive(grantTtl, "grantTtl");
    }

    /**
     * Initiates a private-access request. The returned receipt never discloses
     * whether an identity exists. Challenge material is sent only to a
     * previously enrolled device through the trusted notification port.
     */
    public AccessRequestReceipt requestAccess(AccessRequestCommand command) {
        Objects.requireNonNull(command, "command");
        Optional<EnrolledIdentity> candidate = identities.findByOpaqueHandle(command.opaqueIdentityHandle());

        if (candidate.isPresent()) {
            EnrolledIdentity identity = candidate.get();
            if (identity.isActive() && identity.hasCredential(command.deviceCredentialId())) {
                Instant issuedAt = clock.instant();
                String challengeToken = generateToken();
                String tokenHash = sha256Url(challengeToken);
                UUID challengeId = UUID.randomUUID();

                ChallengeRecord record = new ChallengeRecord(
                        challengeId,
                        tokenHash,
                        identity.identityId(),
                        command.sessionBinding(),
                        command.deviceCredentialId(),
                        command.audience(),
                        command.resource(),
                        command.action(),
                        issuedAt,
                        issuedAt.plus(challengeTtl));

                challenges.saveChallenge(record);

                try {
                    notifications.enqueue(new AccessNotification(
                            challengeId,
                            identity.identityId(),
                            command.deviceCredentialId(),
                            challengeToken,
                            command.audience(),
                            command.resource(),
                            command.action(),
                            issuedAt,
                            record.expiresAt()));
                } catch (RuntimeException deliveryFailure) {
                    // Fail closed: a request that could not be delivered must not remain approvable.
                    challenges.revokeChallenge(tokenHash);
                }
            }
        }

        return new AccessRequestReceipt(true, PUBLIC_RESPONSE_MESSAGE);
    }

    /**
     * Validates an approval and creates a short-lived, context-bound grant.
     * The challenge is consumed atomically only after proof and policy checks.
     */
    public Optional<AccessGrant> approveAccess(AccessApprovalCommand command) {
        Objects.requireNonNull(command, "command");
        String tokenHash = sha256Url(command.challengeToken());
        Instant now = clock.instant();

        Optional<ChallengeRecord> candidate = challenges.findChallengeByTokenHash(tokenHash);
        if (candidate.isEmpty()) {
            return Optional.empty();
        }

        ChallengeRecord challenge = candidate.get();
        if (!challenge.expiresAt().isAfter(now)
                || !challenge.sessionBinding().equals(command.sessionBinding())
                || !challenge.deviceCredentialId().equals(command.deviceCredentialId())) {
            return Optional.empty();
        }

        Optional<EnrolledIdentity> identityResult = identities.findById(challenge.identityId());
        if (identityResult.isEmpty()) {
            return Optional.empty();
        }

        EnrolledIdentity identity = identityResult.get();
        if (!identity.isActive() || !identity.hasCredential(command.deviceCredentialId())) {
            return Optional.empty();
        }

        boolean assertionValid;
        try {
            assertionValid = assertionVerifier.verify(
                    identity,
                    challenge.challengeId(),
                    command.challengeToken(),
                    command.deviceCredentialId(),
                    command.signedAssertion());
        } catch (RuntimeException verificationFailure) {
            assertionValid = false;
        }
        if (!assertionValid) {
            return Optional.empty();
        }

        boolean permitted;
        try {
            permitted = policy.isAllowed(
                    identity,
                    challenge.audience(),
                    challenge.resource(),
                    challenge.action(),
                    now);
        } catch (RuntimeException policyFailure) {
            permitted = false;
        }
        if (!permitted) {
            return Optional.empty();
        }

        if (!challenges.consumeIfCurrent(tokenHash, challenge.challengeId(), now)) {
            return Optional.empty();
        }

        String grantToken = generateToken();
        Instant expiresAt = now.plus(grantTtl);
        grants.saveGrant(new AccessGrantRecord(
                sha256Url(grantToken),
                identity.identityId(),
                challenge.sessionBinding(),
                challenge.deviceCredentialId(),
                challenge.audience(),
                challenge.resource(),
                challenge.action(),
                now,
                expiresAt));

        return Optional.of(new AccessGrant(grantToken, expiresAt));
    }

    private String generateToken() {
        byte[] bytes = new byte[RANDOM_TOKEN_BYTES];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String sha256Url(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", impossible);
        }
    }

    private static Duration requirePositive(Duration value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isZero() || value.isNegative()) {
            throw new IllegalArgumentException(name + " must be positive");
        }
        return value;
    }

    private static void requireText(String value, String name) {
        if (value == null || value.isBlank() || value.length() > 512) {
            throw new IllegalArgumentException(name + " must be non-blank and at most 512 characters");
        }
    }

    public enum IdentityStatus { ACTIVE, SUSPENDED, BLOCKED }

    public record EnrolledIdentity(
            String identityId,
            String opaqueIdentityHandle,
            IdentityStatus status,
            Set<String> credentialIds) {
        public EnrolledIdentity {
            requireText(identityId, "identityId");
            requireText(opaqueIdentityHandle, "opaqueIdentityHandle");
            Objects.requireNonNull(status, "status");
            credentialIds = Set.copyOf(Objects.requireNonNull(credentialIds, "credentialIds"));
        }
        public boolean isActive() { return status == IdentityStatus.ACTIVE; }
        public boolean hasCredential(String credentialId) { return credentialIds.contains(credentialId); }
    }

    public record AccessRequestCommand(
            String opaqueIdentityHandle,
            String sessionBinding,
            String deviceCredentialId,
            String audience,
            String resource,
            String action) {
        public AccessRequestCommand {
            requireText(opaqueIdentityHandle, "opaqueIdentityHandle");
            requireText(sessionBinding, "sessionBinding");
            requireText(deviceCredentialId, "deviceCredentialId");
            requireText(audience, "audience");
            requireText(resource, "resource");
            requireText(action, "action");
        }
    }

    public record AccessRequestReceipt(boolean accepted, String message) { }

    public record AccessNotification(
            UUID challengeId,
            String identityId,
            String deviceCredentialId,
            String challengeToken,
            String audience,
            String resource,
            String action,
            Instant issuedAt,
            Instant expiresAt) {
        public AccessNotification {
            Objects.requireNonNull(challengeId, "challengeId");
            requireText(identityId, "identityId");
            requireText(deviceCredentialId, "deviceCredentialId");
            requireText(challengeToken, "challengeToken");
            requireText(audience, "audience");
            requireText(resource, "resource");
            requireText(action, "action");
            Objects.requireNonNull(issuedAt, "issuedAt");
            Objects.requireNonNull(expiresAt, "expiresAt");
        }
    }

    public record AccessApprovalCommand(
            String challengeToken,
            String sessionBinding,
            String deviceCredentialId,
            byte[] signedAssertion) {
        public AccessApprovalCommand {
            requireText(challengeToken, "challengeToken");
            requireText(sessionBinding, "sessionBinding");
            requireText(deviceCredentialId, "deviceCredentialId");
            Objects.requireNonNull(signedAssertion, "signedAssertion");
            if (signedAssertion.length == 0 || signedAssertion.length > 64 * 1024) {
                throw new IllegalArgumentException("signedAssertion must contain 1..65536 bytes");
            }
            signedAssertion = signedAssertion.clone();
        }
        @Override public byte[] signedAssertion() { return signedAssertion.clone(); }
    }

    public record AccessGrant(String opaqueGrantToken, Instant expiresAt) {
        public AccessGrant {
            requireText(opaqueGrantToken, "opaqueGrantToken");
            Objects.requireNonNull(expiresAt, "expiresAt");
        }
    }

    public record ChallengeRecord(
            UUID challengeId,
            String tokenHash,
            String identityId,
            String sessionBinding,
            String deviceCredentialId,
            String audience,
            String resource,
            String action,
            Instant issuedAt,
            Instant expiresAt) {
        public ChallengeRecord {
            Objects.requireNonNull(challengeId, "challengeId");
            requireText(tokenHash, "tokenHash");
            requireText(identityId, "identityId");
            requireText(sessionBinding, "sessionBinding");
            requireText(deviceCredentialId, "deviceCredentialId");
            requireText(audience, "audience");
            requireText(resource, "resource");
            requireText(action, "action");
            Objects.requireNonNull(issuedAt, "issuedAt");
            Objects.requireNonNull(expiresAt, "expiresAt");
        }
    }

    public record AccessGrantRecord(
            String tokenHash,
            String identityId,
            String sessionBinding,
            String deviceCredentialId,
            String audience,
            String resource,
            String action,
            Instant issuedAt,
            Instant expiresAt) {
        public AccessGrantRecord {
            requireText(tokenHash, "tokenHash");
            requireText(identityId, "identityId");
            requireText(sessionBinding, "sessionBinding");
            requireText(deviceCredentialId, "deviceCredentialId");
            requireText(audience, "audience");
            requireText(resource, "resource");
            requireText(action, "action");
            Objects.requireNonNull(issuedAt, "issuedAt");
            Objects.requireNonNull(expiresAt, "expiresAt");
        }
    }

    public interface IdentityDirectory {
        Optional<EnrolledIdentity> findByOpaqueHandle(String opaqueIdentityHandle);
        Optional<EnrolledIdentity> findById(String identityId);
    }

    public interface ChallengeRepository {
        void saveChallenge(ChallengeRecord record);
        Optional<ChallengeRecord> findChallengeByTokenHash(String tokenHash);
        boolean consumeIfCurrent(String tokenHash, UUID challengeId, Instant now);
        void revokeChallenge(String tokenHash);
    }

    public interface GrantRepository {
        void saveGrant(AccessGrantRecord record);
        Optional<AccessGrantRecord> findGrantByTokenHash(String tokenHash);
        void revokeGrant(String tokenHash);
    }

    /** Must enqueue to a trusted, pre-enrolled device channel; never create a login URL. */
    @FunctionalInterface
    public interface NotificationPort {
        void enqueue(AccessNotification notification);
    }

    /** Production implementation must perform full WebAuthn verification. */
    @FunctionalInterface
    public interface WebAuthnAssertionVerifier {
        boolean verify(EnrolledIdentity identity, UUID challengeId, String challengeToken,
                       String credentialId, byte[] signedAssertion);
    }

    @FunctionalInterface
    public interface AccessPolicy {
        boolean isAllowed(EnrolledIdentity identity, String audience, String resource,
                          String action, Instant evaluatedAt);
    }
}
