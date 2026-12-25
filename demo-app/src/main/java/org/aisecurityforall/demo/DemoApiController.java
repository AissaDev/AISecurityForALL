package org.aisecurityforall.demo;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.aisecurityforall.access.AccessRequestEngine;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api")
public final class DemoApiController {
    private static final String BINDING_COOKIE = "AISF_DEMO_BINDING";
    private static final String GRANT_COOKIE = "AISF_DEMO_GRANT";

    private final AccessRequestEngine accessEngine;
    private final SecureBankingService bankingService;
    private final DemoIdentityDirectory identities;
    private final DemoWebAuthnAdapter webAuthn;
    private final TamperEvidentAuditTrail auditTrail;
    private final AccessRequestRateLimiter rateLimiter;
    private final Clock clock;
    private final String bootstrapToken;
    private final SecureRandom secureRandom = new SecureRandom();

    public DemoApiController(
            AccessRequestEngine accessEngine,
            SecureBankingService bankingService,
            DemoIdentityDirectory identities,
            DemoWebAuthnAdapter webAuthn,
            TamperEvidentAuditTrail auditTrail,
            AccessRequestRateLimiter rateLimiter,
            Clock clock,
            @Value("${aisf.demo.bootstrap-token:}") String bootstrapToken) {
        this.accessEngine = accessEngine;
        this.bankingService = bankingService;
        this.identities = identities;
        this.webAuthn = webAuthn;
        this.auditTrail = auditTrail;
        this.rateLimiter = rateLimiter;
        this.clock = clock;
        this.bootstrapToken = bootstrapToken;
    }

    /** Creates an unprivileged random browser binding. It is not an authentication credential. */
    @GetMapping("/demo/session")
    public SessionResponse establishBrowserBinding(
            @CookieValue(value = BINDING_COOKIE, required = false) String existing,
            HttpServletRequest request,
            HttpServletResponse response) {
        if (existing == null || existing.isBlank()) {
            byte[] random = new byte[32];
            secureRandom.nextBytes(random);
            String binding = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
            ResponseCookie cookie = ResponseCookie.from(BINDING_COOKIE, binding)
                    .httpOnly(true)
                    .secure(request.isSecure())
                    .sameSite("Strict")
                    .path("/")
                    .maxAge(Duration.ofMinutes(5))
                    .build();
            response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
        }
        return new SessionResponse(true);
    }

    @GetMapping("/demo/config")
    public DemoConfigResponse demoConfig() {
        return new DemoConfigResponse(DemoIdentityDirectory.CUSTOMER_HANDLE,
                identities.hasPasskey(), bootstrapToken != null && !bootstrapToken.isBlank());
    }

    @PostMapping("/demo/enrollment/start")
    public DemoWebAuthnAdapter.RegistrationStart startEnrollment(
            @RequestHeader(value = "X-Demo-Bootstrap-Token", required = false) String token,
            @RequestBody EnrollmentStartRequest request) {
        requireBootstrapToken(token);
        return webAuthn.startEnrollment(request.opaqueIdentityHandle());
    }

    @PostMapping("/demo/enrollment/finish")
    public DemoWebAuthnAdapter.EnrollmentResult finishEnrollment(
            @RequestHeader(value = "X-Demo-Bootstrap-Token", required = false) String token,
            @RequestBody EnrollmentFinishRequest request) {
        requireBootstrapToken(token);
        var result = webAuthn.finishEnrollment(request.requestId(), request.credentialJson());
        auditTrail.append("AUTHENTICATOR_ENROLLED", "demo-customer", "identity:demo-customer-001",
                "webauthn:enroll", "SUCCESS");
        return result;
    }

    @PostMapping("/access-requests")
    public AccessRequestEngine.AccessRequestReceipt requestAccess(
            @CookieValue(value = BINDING_COOKIE, required = false) String browserBinding,
            @RequestBody AccessRequestPayload request,
            HttpServletRequest servletRequest) {
        if (!rateLimiter.tryAcquire(servletRequest.getRemoteAddr())) {
            auditTrail.append("ACCESS_REQUEST_THROTTLED", "source-throttled",
                    "access-request", "request:create", "DENIED");
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Request temporarily unavailable");
        }
        if (browserBinding == null || browserBinding.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Request context unavailable");
        }
        auditTrail.append("ACCESS_REQUEST_INITIATED", "browser-session", "account:DEMO-0001",
                "balance:read", "ACCEPTED");
        return accessEngine.requestAccess(new AccessRequestEngine.AccessRequestCommand(
                request.opaqueIdentityHandle(), browserBinding, request.deviceCredentialId(),
                "banking-api", "account:DEMO-0001", "balance:read"));
    }

    @GetMapping("/access-requests/{requestHandle}")
    public PollResponse pollRequest(
            @PathVariable("requestHandle") String requestHandle,
            @CookieValue(value = BINDING_COOKIE, required = false) String browserBinding,
            HttpServletRequest request,
            HttpServletResponse response) {
        if (browserBinding == null || browserBinding.isBlank()) {
            return new PollResponse(AccessRequestEngine.RequestStatus.PENDING);
        }
        var result = accessEngine.pollRequest(requestHandle, browserBinding);
        if (result.status() == AccessRequestEngine.RequestStatus.APPROVED && result.grant().isPresent()) {
            var grant = result.grant().get();
            Duration remaining = Duration.between(clock.instant(), grant.expiresAt());
            if (!remaining.isNegative() && !remaining.isZero()) {
                ResponseCookie grantCookie = ResponseCookie.from(GRANT_COOKIE, grant.opaqueGrantToken())
                        .httpOnly(true)
                        .secure(request.isSecure())
                        .sameSite("Strict")
                        .path("/api/banking")
                        .maxAge(remaining)
                        .build();
                response.addHeader(HttpHeaders.SET_COOKIE, grantCookie.toString());
            }
        }
        // Never serialize the grant token into the JavaScript-visible response.
        return new PollResponse(result.status());
    }

    @GetMapping("/demo-device/requests")
    public List<DemoWebAuthnAdapter.DeviceRequest> pendingDeviceRequests(
            @RequestHeader(value = "X-Demo-Bootstrap-Token", required = false) String token) {
        requireBootstrapToken(token);
        return webAuthn.pendingDeviceRequests();
    }

    @PostMapping("/demo-device/approve")
    public ApprovalResponse approveOnTrustedDevice(
            @RequestHeader(value = "X-Demo-Bootstrap-Token", required = false) String token,
            @RequestBody DeviceApprovalRequest request) {
        requireBootstrapToken(token);
        var grant = accessEngine.approveAccess(new AccessRequestEngine.AccessApprovalCommand(
                request.challengeToken(), request.deviceCredentialId(),
                request.assertionJson().getBytes(StandardCharsets.UTF_8)));
        auditTrail.append("DEVICE_APPROVAL", "trusted-device", "account:DEMO-0001",
                "balance:read", grant.isPresent() ? "APPROVED" : "DENIED");
        grant.ifPresent(ignored -> webAuthn.removePendingApproval(request.challengeId()));
        return new ApprovalResponse(grant.isPresent());
    }

    @GetMapping("/banking/accounts/{accountId}/balance")
    public EncryptedAccountStore.BalanceData readBalance(
            @PathVariable("accountId") String accountId,
            @CookieValue(value = GRANT_COOKIE, required = false) String grantToken,
            @CookieValue(value = BINDING_COOKIE, required = false) String browserBinding) {
        if (!"DEMO-0001".equals(accountId)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        try {
            return bankingService.readBalance(accountId, grantToken, browserBinding);
        } catch (SecureBankingService.AccessDeniedException denied) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied");
        }
    }

    @PostMapping("/banking/grant/revoke")
    public RevokeResponse revokeGrant(
            @CookieValue(value = GRANT_COOKIE, required = false) String grantToken,
            @CookieValue(value = BINDING_COOKIE, required = false) String browserBinding,
            HttpServletRequest request,
            HttpServletResponse response) {
        boolean revoked = bankingService.revokeGrant("DEMO-0001", grantToken, browserBinding);
        ResponseCookie clearGrantCookie = ResponseCookie.from(GRANT_COOKIE, "")
                .httpOnly(true)
                .secure(request.isSecure())
                .sameSite("Strict")
                .path("/api/banking")
                .maxAge(Duration.ZERO)
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, clearGrantCookie.toString());
        return new RevokeResponse(revoked);
    }

    @GetMapping("/demo/audit")
    public AuditResponse auditSnapshot(
            @RequestHeader(value = "X-Demo-Bootstrap-Token", required = false) String token) {
        requireBootstrapToken(token);
        return new AuditResponse(auditTrail.verifyIntegrity(), auditTrail.snapshot());
    }

    private void requireBootstrapToken(String supplied) {
        if (bootstrapToken == null || bootstrapToken.isBlank() || supplied == null
                || !MessageDigest.isEqual(bootstrapToken.getBytes(StandardCharsets.UTF_8),
                                          supplied.getBytes(StandardCharsets.UTF_8))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    public record SessionResponse(boolean ready) { }
    public record DemoConfigResponse(String identityHandle, boolean passkeyReady, boolean bootstrapEnabled) { }
    public record EnrollmentStartRequest(String opaqueIdentityHandle) { }
    public record EnrollmentFinishRequest(String requestId, String credentialJson) { }
    public record AccessRequestPayload(String opaqueIdentityHandle, String deviceCredentialId) { }
    public record PollResponse(AccessRequestEngine.RequestStatus status) { }
    public record DeviceApprovalRequest(UUID challengeId, String challengeToken, String deviceCredentialId,
                                        String assertionJson) { }
    public record ApprovalResponse(boolean approved) { }
    public record RevokeResponse(boolean revoked) { }
    public record AuditResponse(boolean integrityValid, List<TamperEvidentAuditTrail.AuditEvent> events) { }
}
