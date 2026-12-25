package org.aisecurityforall.demo;

import org.aisecurityforall.access.AccessGrantAuthorizer;
import org.springframework.stereotype.Service;

@Service
public final class SecureBankingService {
    private final AccessGrantAuthorizer authorizer;
    private final EncryptedAccountStore accountStore;
    private final TamperEvidentAuditTrail auditTrail;

    public SecureBankingService(AccessGrantAuthorizer authorizer,
                                EncryptedAccountStore accountStore,
                                TamperEvidentAuditTrail auditTrail) {
        this.authorizer = authorizer;
        this.accountStore = accountStore;
        this.auditTrail = auditTrail;
    }

    /** Browser API path: grant and browser binding remain in HttpOnly cookies. */
    public EncryptedAccountStore.BalanceData readBalance(
            String accountId, String opaqueGrantToken, String sessionBinding) {
        String resource = "account:" + accountId;
        if (!"DEMO-0001".equals(accountId)
                || !authorizer.isAuthorizedForResource(
                        opaqueGrantToken, sessionBinding, "banking-api", resource, "balance:read")) {
            deny(resource);
        }
        return decryptAndAudit(accountId, resource);
    }

    /** Revokes a live browser grant after checking the same browser and data scope. */
    public boolean revokeGrant(String accountId, String opaqueGrantToken, String sessionBinding) {
        String resource = "account:" + accountId;
        if (!"DEMO-0001".equals(accountId)
                || !authorizer.isAuthorizedForResource(
                        opaqueGrantToken, sessionBinding, "banking-api", resource, "balance:read")) {
            auditTrail.append("ACCESS_GRANT_REVOKE", "untrusted-caller", resource,
                    "grant:revoke", "DENIED");
            return false;
        }
        authorizer.revoke(opaqueGrantToken);
        auditTrail.append("ACCESS_GRANT_REVOKE", "demo-customer-001", resource,
                "grant:revoke", "ALLOWED");
        return true;
    }

    /** Compatibility helper used by service-level tests and internal callers. */
    public EncryptedAccountStore.BalanceData readBalance(
            String accountId, AccessGrantAuthorizer.AuthorizationCheck authorization) {
        String resource = "account:" + accountId;
        if (!"DEMO-0001".equals(accountId)
                || authorization == null
                || !resource.equals(authorization.resource())
                || !"balance:read".equals(authorization.action())
                || !authorizer.isAuthorized(authorization)) {
            deny(resource);
        }
        return decryptAndAudit(accountId, resource);
    }

    private EncryptedAccountStore.BalanceData decryptAndAudit(String accountId, String resource) {
        EncryptedAccountStore.BalanceData data = accountStore.decryptBalance(accountId);
        auditTrail.append("BANK_DATA_READ", "demo-customer-001", resource,
                "balance:read", "ALLOWED");
        return data;
    }

    private void deny(String resource) {
        auditTrail.append("BANK_DATA_READ", "untrusted-caller", resource,
                "balance:read", "DENIED");
        throw new AccessDeniedException();
    }

    public static final class AccessDeniedException extends RuntimeException {
        public AccessDeniedException() { super("Access denied"); }
    }
}
