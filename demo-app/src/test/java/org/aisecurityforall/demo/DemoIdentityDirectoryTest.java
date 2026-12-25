package org.aisecurityforall.demo;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DemoIdentityDirectoryTest {
    @Test
    void startsWithOnePreEnrolledSyntheticIdentityAndNoPasskeys() {
        DemoIdentityDirectory directory = new DemoIdentityDirectory();
        assertTrue(directory.findByOpaqueHandle(DemoIdentityDirectory.CUSTOMER_HANDLE).isPresent());
        assertTrue(directory.findByOpaqueHandle("unknown").isEmpty());
        assertFalse(directory.hasPasskey());
    }

    @Test
    void addsCredentialOnlyToTheExistingIdentity() {
        DemoIdentityDirectory directory = new DemoIdentityDirectory();
        directory.addCredential("credential-demo-001");
        assertTrue(directory.hasPasskey());
        assertTrue(directory.credentialIds().contains("credential-demo-001"));
        assertTrue(directory.findById(DemoIdentityDirectory.CUSTOMER_ID).orElseThrow()
                .hasCredential("credential-demo-001"));
    }
}
