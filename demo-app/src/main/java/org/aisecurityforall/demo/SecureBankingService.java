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

    public EncryptedAccountStore.BalanceData readBalance(
            String accountId, AccessGrantAuthorizer.AuthorizationCheck authorization) {
        String resource = "account:" + accountId;
        if (authorization == null
                || !resource.equals(authorization.resource())
                || !"balance:read".equals(authorization.action())
                || !authorizer.isAuthorized(authorization)) {
            auditTrail.append("BANK_DATA_READ", "untrusted-caller", resource,
                    "balance:read", "DENIED");
            throw new AccessDeniedException();
        }

        EncryptedAccountStore.BalanceData data = accountStore.decryptBalance(accountId);
        auditTrail.append("BANK_DATA_READ", "demo-customer-001", resource,
                "balance:read", "ALLOWED");
        return data;
    }

    public static final class AccessDeniedException extends RuntimeException {
        public AccessDeniedException() { super("Access denied"); }
    }
}
