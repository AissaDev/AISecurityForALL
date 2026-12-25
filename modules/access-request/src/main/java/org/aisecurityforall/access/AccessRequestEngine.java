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
 * The public request receipt is generic. A random request handle lets only
 * the initiating browser session poll for its result. A trusted device
 * approves the request; it never receives the browser's access grant.
 *
 * The WebAuthn verifier and notification transport are ports. Production
 * adapters must perform full WebAuthn validation and secure push delivery.
 */
public final class AccessRequestEngine {
    public static final String PUBLIC_RESPONSE_MESSAGE =
            "If the supplied identity is eligible and has an enrolled device, an approval request will be sent.";

    private static final int RANDOM_TOKEN_BYTES = 32;

    private final IdentityDirectory identities;
    private final ChallengeRepository challenges;
    private final GrantRepository grants;
    private final RequestRepository requests;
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
            RequestRepository requests,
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
        this.requests = Objects.requireNonNull(requests, "requests");
        this.notifications = Objects.requireNonNull(notifications, "notifications");
        this.assertionVerifier = Objects.requireNonNull(assertionVerifier, "assertionVerifier");
        this.policy = Objects.requireNonNull(policy, "policy");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom");
        this.challengeTtl = requirePositive(challengeTtl, "challengeTtl");
        this.grantTtl = requirePositive(grantTtl, "grantTtl");
    }

    /**
     * Initiates private access. The request handle is random and bound to the
     * initiating browser session; it is not an authentication credential.
     * The public message is the same for unknown and eligible identities.
     */
    public AccessRequestReceipt requestAccess(AccessRequestCommand command) {
        Objects.requireNonNull(command, "command");

        Instant issuedAt = clock.instant();
        String requestHandle = generateToken();
        String requestHandleHash = sha256Url(requestHandle);
        requests.saveRequest(new AccessRequestRecord(
                requestHandleHash,
                command.sessionBinding(),
                issuedAt,
                issuedAt.plus(challengeTtl),
                Optional.empty()));

        Optional<EnrolledIdentity> candidate =
                identities.findByOpaqueHandle(command.opaqueIdentityHandle());

        if (candidate.isPresent()) {
            EnrolledIdentity identity = candidate.get();
            if (identity.isActive() && identity.hasCredential(command.deviceCredentialId())) {
                String challengeToken = generateToken();
                String challengeTokenHash = sha256Url(challengeToken);
                UUID challengeId = UUID.randomUUID();

                ChallengeRecord record = new ChallengeRecord(
                        challengeId,
                        challengeTokenHash,
                        requestHandleHash,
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
                    // Fail closed; the browser receives the same generic receipt.
                    challenges.revokeChallenge(challengeTokenHash);
                }
            }
        }

        return new AccessRequestReceipt(true, PUBLIC_RESPONSE_MESSAGE, requestHandle);
    }

    /**
     * Called by the trusted-device channel after validating a passkey assertion.
     * No browser session binding is accepted from that device: the original
     * binding is read from the server-side challenge record.
     */
    public Optional<AccessGrant> approveAccess(AccessApprovalCommand command) {
        Objects.requireNonNull(command, "command");
        String challengeTokenHash = sha256Url(command.challengeToken());
        Instant now = clock.instant();

        Optional<ChallengeRecord> candidate =
                challenges.findChallengeByTokenHash(challengeTokenHash);
        if (candidate.isEmpty()) {
            return Optional.empty();
        }

        ChallengeRecord challenge = candidate.get();
        if (!challenge.expiresAt().isAfter(now)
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
        if (!permitted || !challenges.consumeIfCurrent(challengeTokenHash, challenge.challengeId(), now)) {
            return Optional.empty();
        }

        String grantToken = generateToken();
        Instant grantExpiresAt = now.plus(grantTtl);
        AccessGrant grant = new AccessGrant(grantToken, grantExpiresAt);
        grants.saveGrant(new AccessGrantRecord(
                sha256Url(grantToken),
                identity.identityId(),
                challenge.sessionBinding(),
                challenge.deviceCredentialId(),
                challenge.audience(),
                challenge.resource(),
                challenge.action(),
                now,
                grantExpiresAt));

        boolean deliveredToOriginatingSession = requests.markApproved(
                challenge.requestHandleHash(), grant, now);
        if (!deliveredToOriginatingSession) {
            grants.revokeGrant(sha256Url(grantToken));
            return Optional.empty();
        }
        return Optional.of(grant);
    }

    /**
     * Only the browser session that initiated the request can retrieve its
     * approved grant. Unknown handles and wrong-session polling are indistinguishable.
     */
    public AccessRequestPollResult pollRequest(String requestHandle, String sessionBinding) {
        requireText(requestHandle, "requestHandle");
        requireText(sessionBinding, "sessionBinding");

        Optional<AccessRequestRecord> found =
                requests.findRequestByHandleHash(sha256Url(requestHandle));
        if (found.isEmpty()) {
            return new AccessRequestPollResult(RequestStatus.PENDING, Optional.empty());
        }

        AccessRequestRecord request = found.get();
        if (!constantTimeEquals(request.sessionBinding(), sessionBinding)) {
            return new AccessRequestPollResult(RequestStatus.PENDING, Optional.empty());
        }

        Instant now = clock.instant();
        if (!request.expiresAt().isAfter(now)) {
            return new AccessRequestPollResult(RequestStatus.EXPIRED, Optional.empty());
        }

        if (request.approvedGrant().isPresent()) {
            AccessGrant grant = request.approvedGrant().get();
            if (grant.expiresAt().isAfter(now)) {
                return new AccessRequestPollResult(RequestStatus.APPROVED, Optional.of(grant));
            }
            return new AccessRequestPollResult(RequestStatus.EXPIRED, Optional.empty());
        }

        return new AccessRequestPollResult(RequestStatus.PENDING, Optional.empty());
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

    private static boolean constantTimeEquals(String left, String right) {
        return MessageDigest.isEqual(
                left.getBytes(StandardCharsets.UTF_8),
                right.getBytes(StandardCharsets.UTF_8));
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
    public enum RequestStatus { PENDING, APPROVED, EXPIRED }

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

    public record AccessRequestReceipt(boolean accepted, String message, String requestHandle) {
        public AccessRequestReceipt {
            Objects.requireNonNull(message, "message");
            requireText(requestHandle, "requestHandle");
        }
    }

    public record AccessRequestPollResult(RequestStatus status, Optional<AccessGrant> grant) {
        public AccessRequestPollResult {
            Objects.requireNonNull(status, "status");
            grant = Objects.requireNonNull(grant, "grant");
        }
    }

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
            String deviceCredentialId,
            byte[] signedAssertion) {
        public AccessApprovalCommand {
            requireText(challengeToken, "challengeToken");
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

    public record AccessRequestRecord(
            String requestHandleHash,
            String sessionBinding,
            Instant createdAt,
            Instant expiresAt,
            Optional<AccessGrant> approvedGrant) {
        public AccessRequestRecord {
            requireText(requestHandleHash, "requestHandleHash");
            requireText(sessionBinding, "sessionBinding");
            Objects.requireNonNull(createdAt, "createdAt");
            Objects.requireNonNull(expiresAt, "expiresAt");
            approvedGrant = Objects.requireNonNull(approvedGrant, "approvedGrant");
        }
    }

    public record ChallengeRecord(
            UUID challengeId,
            String tokenHash,
            String requestHandleHash,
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
            requireText(requestHandleHash, "requestHandleHash");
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

    public interface RequestRepository {
        void saveRequest(AccessRequestRecord record);
        Optional<AccessRequestRecord> findRequestByHandleHash(String handleHash);
        boolean markApproved(String handleHash, AccessGrant grant, Instant now);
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
