package org.aisecurityforall.demo;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DemoWebAuthnAdapterTest {
    @Test
    void startsPasskeyEnrollmentOnlyForThePreEnrolledIdentity() {
        DemoIdentityDirectory identities = new DemoIdentityDirectory();
        DemoCredentialRepository credentials = new DemoCredentialRepository(identities);
        DemoWebAuthnAdapter adapter = new DemoWebAuthnAdapter(
                identities, credentials, "localhost", "AISecurityForALL Demo", "http://localhost:8080");

        var start = adapter.startEnrollment(DemoIdentityDirectory.CUSTOMER_HANDLE);
        assertNotNull(start.requestId());
        assertTrue(start.publicKeyOptionsJson().contains("challenge"));
        assertTrue(adapter.hasPendingEnrollmentForTest(start.requestId()));

        assertThrows(IllegalArgumentException.class,
                () -> adapter.startEnrollment("UNKNOWN-IDENTITY"));
    }
}
