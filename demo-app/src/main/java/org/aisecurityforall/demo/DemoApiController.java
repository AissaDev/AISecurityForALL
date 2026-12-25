package org.aisecurityforall.demo;

import org.aisecurityforall.access.AccessGrantAuthorizer;
import org.aisecurityforall.access.AccessRequestEngine;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@RestController
@RequestMapping("/api")
public final class DemoApiController {
    private final AccessRequestEngine accessEngine;
    private final AccessGrantAuthorizer grantAuthorizer;
    private final DemoIdentityDirectory identities;
    private final DemoWebAuthnAdapter webAuthn;
    private final String bootstrapToken;

    public DemoApiController(AccessRequestEngine accessEngine, AccessGrantAuthorizer grantAuthorizer,
                             DemoIdentityDirectory identities, DemoWebAuthnAdapter webAuthn,
                             @Value("${aisf.demo.bootstrap-token:}") String bootstrapToken) {
        this.accessEngine = accessEngine;
        this.grantAuthorizer = grantAuthorizer;
        this.identities = identities;
        this.webAuthn = webAuthn;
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
        return webAuthn.finishEnrollment(request.requestId(), request.credentialJson());
    }

    @PostMapping("/access-requests")
    public AccessRequestEngine.AccessRequestReceipt requestAccess(@RequestBody AccessRequestPayload request) {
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
        grant.ifPresent(ignored -> webAuthn.removePendingApproval(request.challengeId()));
        return new ApprovalResponse(grant.isPresent());
    }

    @GetMapping("/banking/accounts/{accountId}/balance")
    public BalanceResponse readBalance(
            @PathVariable String accountId,
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestHeader(value = "X-Session-Binding", required = false) String sessionBinding,
            @RequestHeader(value = "X-Device-Credential", required = false) String deviceCredentialId) {
        if (!"DEMO-0001".equals(accountId)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        if (authorization == null || !authorization.startsWith("Bearer ")
                || sessionBinding == null || deviceCredentialId == null) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied");
        }
        String grantToken = authorization.substring("Bearer ".length()).trim();
        boolean authorized = grantAuthorizer.isAuthorized(new AccessGrantAuthorizer.AuthorizationCheck(
                grantToken, sessionBinding, deviceCredentialId,
                "banking-api", "account:DEMO-0001", "balance:read"));
        if (!authorized) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied");
        return new BalanceResponse(accountId, "EUR", new BigDecimal("1250.75"), "SYNTHETIC");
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
    public record DeviceApprovalRequest(UUID challengeId, String challengeToken,
                                        String deviceCredentialId, String assertionJson) { }
    public record ApprovalResponse(boolean approved) { }
    public record BalanceResponse(String accountId, String currency, BigDecimal balance, String dataClassification) { }
}
