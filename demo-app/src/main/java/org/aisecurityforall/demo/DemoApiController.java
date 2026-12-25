package org.aisecurityforall.demo;

import org.aisecurityforall.access.AccessRequestEngine;
import org.aisecurityforall.access.AccessGrantAuthorizer;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@RestController
@RequestMapping("/api")
public final class DemoApiController {
    private final AccessRequestEngine accessEngine;
    private final SecureBankingService bankingService;
    private final DemoIdentityDirectory identities;
    private final DemoWebAuthnAdapter webAuthn;
    private final TamperEvidentAuditTrail auditTrail;
    private final AccessRequestRateLimiter rateLimiter;
    private final String bootstrapToken;

    public DemoApiController(
            AccessRequestEngine accessEngine,
            SecureBankingService bankingService,
            DemoIdentityDirectory identities,
            DemoWebAuthnAdapter webAuthn,
            TamperEvidentAuditTrail auditTrail,
            AccessRequestRateLimiter rateLimiter,
            @Value("${aisf.demo.bootstrap-token:}") String bootstrapToken) {
        this.accessEngine = accessEngine;
        this.bankingService = bankingService;
        this.identities = identities;
        this.webAuthn = webAuthn;
        this.auditTrail = auditTrail;
        this.rateLimiter = rateLimiter;
        this.bootstrapToken = bootstrapToken;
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
            @RequestBody AccessRequestPayload request, HttpServletRequest servletRequest) {
        if (!rateLimiter.tryAcquire(servletRequest.getRemoteAddr())) {
            auditTrail.append("ACCESS_REQUEST_THROTTLED", "source-throttled",
                    "access-request", "request:create", "DENIED");
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Request temporarily unavailable");
        }
        auditTrail.append("ACCESS_REQUEST_INITIATED", "browser-session", "account:DEMO-0001",
                "balance:read", "ACCEPTED");
        return accessEngine.requestAccess(new AccessRequestEngine.AccessRequestCommand(
                request.opaqueIdentityHandle(), request.sessionBinding(), request.deviceCredentialId(),
                "banking-api", "account:DEMO-0001", "balance:read"));
    }

    @GetMapping("/access-requests/{requestHandle}")
    public AccessRequestEngine.AccessRequestPollResult pollRequest(
            @PathVariable String requestHandle,
            @RequestHeader(value = "X-Session-Binding", required = false) String sessionBinding) {
        if (sessionBinding == null || sessionBinding.isBlank()) {
            return new AccessRequestEngine.AccessRequestPollResult(
                    AccessRequestEngine.RequestStatus.PENDING, Optional.empty());
        }
        return accessEngine.pollRequest(requestHandle, sessionBinding);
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
            @PathVariable String accountId,
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestHeader(value = "X-Session-Binding", required = false) String sessionBinding,
            @RequestHeader(value = "X-Device-Credential", required = false) String deviceCredentialId) {
        if (!"DEMO-0001".equals(accountId)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        AccessGrantAuthorizer.AuthorizationCheck check = null;
        if (authorization != null && authorization.startsWith("Bearer ")
                && sessionBinding != null && deviceCredentialId != null) {
            check = new AccessGrantAuthorizer.AuthorizationCheck(
                    authorization.substring("Bearer ".length()).trim(),
                    sessionBinding, deviceCredentialId,
                    "banking-api", "account:DEMO-0001", "balance:read");
        }
        try {
            return bankingService.readBalance(accountId, check);
        } catch (SecureBankingService.AccessDeniedException denied) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied");
        }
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

    public record DemoConfigResponse(String identityHandle, boolean passkeyReady, boolean bootstrapEnabled) { }
    public record EnrollmentStartRequest(String opaqueIdentityHandle) { }
    public record EnrollmentFinishRequest(String requestId, String credentialJson) { }
    public record AccessRequestPayload(String opaqueIdentityHandle, String sessionBinding, String deviceCredentialId) { }
    public record DeviceApprovalRequest(UUID challengeId, String challengeToken, String deviceCredentialId,
                                        String assertionJson) { }
    public record ApprovalResponse(boolean approved) { }
    public record AuditResponse(boolean integrityValid, List<TamperEvidentAuditTrail.AuditEvent> events) { }
}
