package org.aisecurityforall.demo;

import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import org.aisecurityforall.access.AccessRequestEngine;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * WebAuthn/passkey verifier. Push delivery is simulated for localhost only;
 * production must use a protected, authenticated mobile notification channel.
 */
@Component
public final class DemoWebAuthnAdapter implements
        AccessRequestEngine.NotificationPort,
        AccessRequestEngine.WebAuthnAssertionVerifier {

    private static final Duration REGISTRATION_TTL = Duration.ofMinutes(5);

    private final DemoIdentityDirectory identities;
    private final DemoCredentialRepository credentials;
    private final RelyingParty relyingParty;
    private final Clock clock;
    private final ConcurrentMap<String, PendingRegistration> registrations = new ConcurrentHashMap<>();
    private final ConcurrentMap<UUID, PendingApproval> approvals = new ConcurrentHashMap<>();

    public DemoWebAuthnAdapter(
            DemoIdentityDirectory identities,
            DemoCredentialRepository credentials,
            @Value("${aisf.webauthn.rp-id:localhost}") String rpId,
            @Value("${aisf.webauthn.rp-name:AISecurityForALL Demo}") String rpName,
            @Value("${aisf.webauthn.origin:http://localhost:8080}") String origin,
            Clock clock) {
        this.identities = identities;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.credentials = credentials;
        RelyingPartyIdentity rpIdentity = RelyingPartyIdentity.builder().id(rpId).name(rpName).build();
        this.relyingParty = RelyingParty.builder()
                .identity(rpIdentity)
                .credentialRepository(credentials)
                .origins(Set.of(origin))
                .allowOriginPort(false)
                .allowOriginSubdomain(false)
                .allowUntrustedAttestation(true)
                .validateSignatureCounter(true)
                .build();
    }

    public RegistrationStart startEnrollment(String opaqueIdentityHandle) {
        Instant now = clock.instant();
        cleanupExpiredState(now);
        AccessRequestEngine.EnrolledIdentity identity = identities.findByOpaqueHandle(opaqueIdentityHandle)
                .orElseThrow(() -> new IllegalArgumentException("Only a pre-enrolled demo identity can add a passkey"));
        if (!identity.isActive()) throw new IllegalStateException("Demo identity is not active");

        UserIdentity user = UserIdentity.builder()
                .name(identity.identityId())
                .displayName("AISecurityForALL demo customer")
                .id(identities.userHandle())
                .build();
        PublicKeyCredentialCreationOptions options = relyingParty.startRegistration(
                StartRegistrationOptions.builder()
                        .user(user)
                        .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                                .residentKey(ResidentKeyRequirement.REQUIRED)
                                .userVerification(UserVerificationRequirement.REQUIRED)
                                .build())
                        .build());

        String requestId = UUID.randomUUID().toString();
        registrations.put(requestId, new PendingRegistration(identity.identityId(), options, now.plus(REGISTRATION_TTL)));
        try {
            return new RegistrationStart(requestId, options.toCredentialsCreateJson());
        } catch (Exception serializationFailure) {
            registrations.remove(requestId);
            throw new IllegalStateException("Could not serialize WebAuthn registration options", serializationFailure);
        }
    }

    public EnrollmentResult finishEnrollment(String requestId, String credentialJson) {
        Instant now = clock.instant();
        cleanupExpiredState(now);
        PendingRegistration pending = requestId == null ? null : registrations.remove(requestId);
        if (pending == null || !pending.expiresAt().isAfter(now)) {
            throw new IllegalArgumentException("No enrollment is pending or the request has expired");
        }
        try {
            var credential = PublicKeyCredential.parseRegistrationResponseJson(credentialJson);
            RegistrationResult result = relyingParty.finishRegistration(
                    FinishRegistrationOptions.builder().request(pending.options()).response(credential).build());
            if (!result.isUserVerified()) throw new IllegalArgumentException("User verification was not performed");

            RegisteredCredential registered = RegisteredCredential.builder()
                    .credentialId(result.getKeyId().getId())
                    .userHandle(pending.options().getUser().getId())
                    .publicKeyCose(result.getPublicKeyCose())
                    .signatureCount(result.getSignatureCount())
                    .build();

            credentials.addCredential(pending.identityId(), registered, result.getKeyId());
            String credentialId = result.getKeyId().getId().getBase64Url();
            identities.addCredential(credentialId);
            return new EnrollmentResult(credentialId, identities.hasPasskey());
        } catch (Exception exception) {
            throw new IllegalArgumentException("Passkey enrollment failed", exception);
        }
    }

    @Override
    public void enqueue(AccessRequestEngine.AccessNotification notification) {
        Instant now = clock.instant();
        cleanupExpiredState(now);
        if (!notification.expiresAt().isAfter(now)) return;
        AssertionRequest request = relyingParty.startAssertion(
                StartAssertionOptions.builder()
                        .username(notification.identityId())
                        .userVerification(UserVerificationRequirement.REQUIRED)
                        .build());
        try {
            approvals.put(notification.challengeId(),
                    new PendingApproval(notification, request, request.toCredentialsGetJson()));
        } catch (Exception serializationFailure) {
            throw new IllegalStateException("Could not serialize WebAuthn assertion options", serializationFailure);
        }
    }

    @Override
    public boolean verify(
            AccessRequestEngine.EnrolledIdentity identity,
            UUID challengeId,
            String challengeToken,
            String credentialId,
            byte[] signedAssertion) {
        cleanupExpiredState(clock.instant());
        PendingApproval pending = approvals.get(challengeId);
        if (pending == null
                || !pending.notification().challengeToken().equals(challengeToken)
                || !pending.notification().deviceCredentialId().equals(credentialId)
                || !pending.notification().identityId().equals(identity.identityId())) {
            return false;
        }
        try {
            String assertionJson = new String(signedAssertion, StandardCharsets.UTF_8);
            var credential = PublicKeyCredential.parseAssertionResponseJson(assertionJson);
            AssertionResult result = relyingParty.finishAssertion(
                    FinishAssertionOptions.builder().request(pending.request()).response(credential).build());
            if (!result.isSuccess()
                    || !result.isUserVerified()
                    || !identity.identityId().equals(result.getUsername())
                    || !credentialId.equals(result.getCredential().getCredentialId().getBase64Url())) {
                return false;
            }
            credentials.updateSignatureCount(result.getCredential().getCredentialId(), result.getSignatureCount());
            return true;
        } catch (Exception verificationFailure) {
            return false;
        }
    }

    public List<DeviceRequest> pendingDeviceRequests() {
        Instant now = clock.instant();
        cleanupExpiredState(now);
        return approvals.values().stream()
                .map(p -> new DeviceRequest(
                        p.notification().challengeId(),
                        p.notification().challengeToken(),
                        p.notification().deviceCredentialId(),
                        p.notification().audience(),
                        p.notification().resource(),
                        p.notification().action(),
                        p.publicKeyOptionsJson(),
                        p.notification().expiresAt()))
                .toList();
    }

    public void removePendingApproval(UUID challengeId) { approvals.remove(challengeId); }

    private void cleanupExpiredState(Instant now) {
        registrations.entrySet().removeIf(entry -> !entry.getValue().expiresAt().isAfter(now));
        approvals.entrySet().removeIf(entry -> !entry.getValue().notification().expiresAt().isAfter(now));
    }

    public record RegistrationStart(String requestId, String publicKeyOptionsJson) { }
    public record EnrollmentResult(String credentialId, boolean passkeyReady) { }
    public record DeviceRequest(UUID challengeId, String challengeToken, String deviceCredentialId,
                                String audience, String resource, String action,
                                String publicKeyOptionsJson, Instant expiresAt) { }
    private record PendingRegistration(String identityId, PublicKeyCredentialCreationOptions options,
                                       Instant expiresAt) { }
    private record PendingApproval(AccessRequestEngine.AccessNotification notification,
                                   AssertionRequest request, String publicKeyOptionsJson) { }
}
