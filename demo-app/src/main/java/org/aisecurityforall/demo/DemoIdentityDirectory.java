package org.aisecurityforall.demo;

import com.yubico.webauthn.data.ByteArray;
import org.aisecurityforall.access.AccessRequestEngine;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/** Synthetic pre-enrolled identity for the localhost-only bank demonstrator. */
@Component
public final class DemoIdentityDirectory implements AccessRequestEngine.IdentityDirectory {
    public static final String CUSTOMER_ID = "demo-customer-001";
    public static final String CUSTOMER_HANDLE = "DEMO-CUSTOMER-001";

    private final AtomicReference<AccessRequestEngine.EnrolledIdentity> identity;
    private final ByteArray userHandle;

    public DemoIdentityDirectory() {
        byte[] randomHandle = new byte[32];
        new SecureRandom().nextBytes(randomHandle);
        this.userHandle = new ByteArray(randomHandle);
        this.identity = new AtomicReference<>(new AccessRequestEngine.EnrolledIdentity(
                CUSTOMER_ID, CUSTOMER_HANDLE, AccessRequestEngine.IdentityStatus.ACTIVE, Set.of()));
    }

    @Override
    public Optional<AccessRequestEngine.EnrolledIdentity> findByOpaqueHandle(String handle) {
        AccessRequestEngine.EnrolledIdentity current = identity.get();
        return current.opaqueIdentityHandle().equals(handle) ? Optional.of(current) : Optional.empty();
    }

    @Override
    public Optional<AccessRequestEngine.EnrolledIdentity> findById(String identityId) {
        AccessRequestEngine.EnrolledIdentity current = identity.get();
        return current.identityId().equals(identityId) ? Optional.of(current) : Optional.empty();
    }

    public ByteArray userHandleForUsername(String username) {
        if (!CUSTOMER_ID.equals(username)) throw new IllegalArgumentException("Unknown demo identity");
        return userHandle;
    }

    public Optional<String> usernameForUserHandle(ByteArray candidate) {
        return userHandle.equals(candidate) ? Optional.of(CUSTOMER_ID) : Optional.empty();
    }

    public synchronized void addCredential(String credentialId) {
        AccessRequestEngine.EnrolledIdentity current = identity.get();
        java.util.HashSet<String> updated = new java.util.HashSet<>(current.credentialIds());
        updated.add(credentialId);
        identity.set(new AccessRequestEngine.EnrolledIdentity(
                current.identityId(), current.opaqueIdentityHandle(), current.status(), updated));
    }

    public ByteArray userHandle() { return userHandle; }
    public boolean hasPasskey() { return !identity.get().credentialIds().isEmpty(); }
    public Set<String> credentialIds() { return identity.get().credentialIds(); }
}
