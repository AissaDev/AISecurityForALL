package org.aisecurityforall.demo;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import org.springframework.stereotype.Component;

import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/** In-memory credential repository for local demonstration only. */
@Component
public final class DemoCredentialRepository implements CredentialRepository {
    private final DemoIdentityDirectory identities;
    private final ConcurrentMap<String, RegisteredCredential> byCredentialId = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, Set<PublicKeyCredentialDescriptor>> byUsername = new ConcurrentHashMap<>();

    public DemoCredentialRepository(DemoIdentityDirectory identities) {
        this.identities = identities;
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return Set.copyOf(byUsername.getOrDefault(username, Set.of()));
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        if (!DemoIdentityDirectory.CUSTOMER_ID.equals(username)) return Optional.empty();
        return Optional.of(identities.userHandleForUsername(username));
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        return identities.usernameForUserHandle(userHandle);
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        RegisteredCredential found = byCredentialId.get(credentialId.getBase64Url());
        if (found == null || !found.getUserHandle().equals(userHandle)) return Optional.empty();
        return Optional.of(found);
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        RegisteredCredential found = byCredentialId.get(credentialId.getBase64Url());
        return found == null ? Set.of() : Set.of(found);
    }

    public void addCredential(String username, RegisteredCredential registered,
                              PublicKeyCredentialDescriptor descriptor) {
        String id = registered.getCredentialId().getBase64Url();
        byCredentialId.put(id, registered);
        byUsername.compute(username, (key, current) -> {
            Set<PublicKeyCredentialDescriptor> updated = new HashSet<>(current == null ? Set.of() : current);
            updated.add(descriptor);
            return Set.copyOf(updated);
        });
    }

    public void updateSignatureCount(ByteArray credentialId, long signatureCount) {
        byCredentialId.compute(credentialId.getBase64Url(), (key, current) -> {
            if (current == null) throw new IllegalStateException("Credential disappeared");
            return RegisteredCredential.builder()
                    .credentialId(current.getCredentialId())
                    .userHandle(current.getUserHandle())
                    .publicKeyCose(current.getPublicKeyCose())
                    .signatureCount(signatureCount)
                    .build();
        });
    }
}
