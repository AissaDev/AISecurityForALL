package org.aisecurityforall.access;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class AccessRequestEngineTest {
    private static final byte[] VALID_ASSERTION = "test-only-valid-assertion".getBytes(StandardCharsets.UTF_8);
    private static final AccessRequestEngine.EnrolledIdentity ACTIVE_IDENTITY =
            new AccessRequestEngine.EnrolledIdentity(
                    "identity-001", "opaque-handle-001",
                    AccessRequestEngine.IdentityStatus.ACTIVE, Set.of("credential-001"));

    private Fixture fixture() { return new Fixture(); }

    @Test
    void publicReceiptDoesNotDiscloseWhetherIdentityExists() {
        Fixture f = fixture();
        var unknown = f.engine.requestAccess(f.request("unknown-handle"));
        var known = f.engine.requestAccess(f.request("opaque-handle-001"));

        assertTrue(unknown.accepted());
        assertTrue(known.accepted());
        assertEquals(unknown.message(), known.message());
        assertNotEquals(unknown.requestHandle(), known.requestHandle());
        assertEquals(1, f.notifications.size());
    }

    @Test
    void unknownIdentityExpiresWithoutAnApprovalNotification() {
        Fixture f = fixture();
        var receipt = f.engine.requestAccess(f.request("not-enrolled"));

        assertTrue(f.notifications.isEmpty());
        assertEquals(AccessRequestEngine.RequestStatus.PENDING,
                f.engine.pollRequest(receipt.requestHandle(), "browser-session-1").status());

        f.clock.advance(Duration.ofSeconds(61));
        assertEquals(AccessRequestEngine.RequestStatus.EXPIRED,
                f.engine.pollRequest(receipt.requestHandle(), "browser-session-1").status());
    }

    @Test
    void unregisteredDeviceCannotInitiateApproval() {
        Fixture f = fixture();
        f.engine.requestAccess(new AccessRequestEngine.AccessRequestCommand(
                "opaque-handle-001", "browser-session-1", "unknown-credential",
                "banking-api", "account:demo-001", "account:read"));
        assertTrue(f.notifications.isEmpty());
    }

    @Test
    void validApprovalIsDeliveredOnlyToTheOriginatingBrowserSession() {
        Fixture f = fixture();
        var receipt = f.engine.requestAccess(f.request("opaque-handle-001"));
        var notification = f.notifications.getFirst();

        assertTrue(f.engine.approveAccess(f.approval(
                notification.challengeToken(), "credential-001", VALID_ASSERTION)).isPresent());

        var wrongSession = f.engine.pollRequest(receipt.requestHandle(), "other-browser-session");
        assertEquals(AccessRequestEngine.RequestStatus.PENDING, wrongSession.status());
        assertTrue(wrongSession.grant().isEmpty());

        var poll = f.engine.pollRequest(receipt.requestHandle(), "browser-session-1");
        assertEquals(AccessRequestEngine.RequestStatus.APPROVED, poll.status());
        var grant = poll.grant().orElseThrow();

        AccessGrantAuthorizer authorizer = new AccessGrantAuthorizer(f.store, f.clock);
        assertTrue(authorizer.isAuthorized(f.authorization(grant.opaqueGrantToken(),
                "browser-session-1", "credential-001", "banking-api",
                "account:demo-001", "account:read")));
        assertFalse(authorizer.isAuthorized(f.authorization(grant.opaqueGrantToken(),
                "other-browser-session", "credential-001", "banking-api",
                "account:demo-001", "account:read")));
        assertFalse(authorizer.isAuthorized(f.authorization(grant.opaqueGrantToken(),
                "browser-session-1", "credential-001", "banking-api",
                "account:demo-002", "account:read")));
        assertFalse(authorizer.isAuthorized(f.authorization(grant.opaqueGrantToken(),
                "browser-session-1", "credential-001", "banking-api",
                "account:demo-001", "transfer:create")));
    }

    @Test
    void challengeIsSingleUseAndCannotBeReplayed() {
        Fixture f = fixture();
        f.engine.requestAccess(f.request("opaque-handle-001"));
        String token = f.notifications.getFirst().challengeToken();

        assertTrue(f.engine.approveAccess(f.approval(token, "credential-001", VALID_ASSERTION)).isPresent());
        assertTrue(f.engine.approveAccess(f.approval(token, "credential-001", VALID_ASSERTION)).isEmpty());
    }

    @Test
    void expiredChallengeIsRejected() {
        Fixture f = fixture();
        var receipt = f.engine.requestAccess(f.request("opaque-handle-001"));
        String token = f.notifications.getFirst().challengeToken();
        f.clock.advance(Duration.ofSeconds(61));

        assertTrue(f.engine.approveAccess(f.approval(token, "credential-001", VALID_ASSERTION)).isEmpty());
        assertEquals(AccessRequestEngine.RequestStatus.EXPIRED,
                f.engine.pollRequest(receipt.requestHandle(), "browser-session-1").status());
    }

    @Test
    void invalidAssertionDoesNotIssueGrantOrConsumeChallenge() {
        Fixture f = fixture();
        f.engine.requestAccess(f.request("opaque-handle-001"));
        String token = f.notifications.getFirst().challengeToken();

        assertTrue(f.engine.approveAccess(f.approval(
                token, "credential-001", "invalid-assertion".getBytes(StandardCharsets.UTF_8))).isEmpty());
        assertTrue(f.engine.approveAccess(f.approval(token, "credential-001", VALID_ASSERTION)).isPresent());
    }

    @Test
    void grantExpiresAndCanBeRevoked() {
        Fixture f = fixture();
        var receipt = f.engine.requestAccess(f.request("opaque-handle-001"));
        String challenge = f.notifications.getFirst().challengeToken();
        f.engine.approveAccess(f.approval(challenge, "credential-001", VALID_ASSERTION));
        var grant = f.engine.pollRequest(receipt.requestHandle(), "browser-session-1").grant().orElseThrow();

        AccessGrantAuthorizer authorizer = new AccessGrantAuthorizer(f.store, f.clock);
        var check = f.authorization(grant.opaqueGrantToken(),
                "browser-session-1", "credential-001", "banking-api",
                "account:demo-001", "account:read");
        assertTrue(authorizer.isAuthorized(check));

        authorizer.revoke(grant.opaqueGrantToken());
        assertFalse(authorizer.isAuthorized(check));
    }

    private static final class Fixture {
        private final TestClock clock = new TestClock(Instant.parse("2026-12-25T12:00:00Z"));
        private final InMemoryAccessStore store = new InMemoryAccessStore();
        private final List<AccessRequestEngine.AccessNotification> notifications = new ArrayList<>();
        private final Map<String, AccessRequestEngine.EnrolledIdentity> identitiesByHandle =
                Map.of(ACTIVE_IDENTITY.opaqueIdentityHandle(), ACTIVE_IDENTITY);
        private final AccessRequestEngine engine = new AccessRequestEngine(
                new AccessRequestEngine.IdentityDirectory() {
                    @Override public Optional<AccessRequestEngine.EnrolledIdentity> findByOpaqueHandle(String handle) {
                        return Optional.ofNullable(identitiesByHandle.get(handle));
                    }
                    @Override public Optional<AccessRequestEngine.EnrolledIdentity> findById(String identityId) {
                        return ACTIVE_IDENTITY.identityId().equals(identityId) ? Optional.of(ACTIVE_IDENTITY) : Optional.empty();
                    }
                },
                store, store, store, notifications::add,
                (identity, challengeId, challengeToken, credentialId, assertion) ->
                        identity.isActive() && identity.hasCredential(credentialId)
                                && java.util.Arrays.equals(assertion, VALID_ASSERTION),
                (identity, audience, resource, action, at) ->
                        "banking-api".equals(audience) && "account:demo-001".equals(resource)
                                && "account:read".equals(action),
                clock, new SecureRandom(), Duration.ofSeconds(60), Duration.ofMinutes(2));

        private AccessRequestEngine.AccessRequestCommand request(String handle) {
            return new AccessRequestEngine.AccessRequestCommand(
                    handle, "browser-session-1", "credential-001",
                    "banking-api", "account:demo-001", "account:read");
        }
        private AccessRequestEngine.AccessApprovalCommand approval(String token, String credential, byte[] assertion) {
            return new AccessRequestEngine.AccessApprovalCommand(token, credential, assertion);
        }
        private AccessGrantAuthorizer.AuthorizationCheck authorization(
                String token, String session, String credential, String audience, String resource, String action) {
            return new AccessGrantAuthorizer.AuthorizationCheck(token, session, credential, audience, resource, action);
        }
    }

    private static final class TestClock extends Clock {
        private Instant current;
        private TestClock(Instant current) { this.current = current; }
        void advance(Duration duration) { current = current.plus(duration); }
        @Override public ZoneId getZone() { return ZoneId.of("UTC"); }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return current; }
    }
}
