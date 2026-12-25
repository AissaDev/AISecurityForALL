package org.aisecurityforall.demo;

import org.aisecurityforall.access.AccessRequestEngine;
import org.aisecurityforall.access.AccessGrantAuthorizer;
import org.aisecurityforall.access.InMemoryAccessStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class DemoApiControllerSecurityTest {
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        Clock clock = Clock.systemUTC();
        InMemoryAccessStore store = new InMemoryAccessStore();
        DemoIdentityDirectory identities = new DemoIdentityDirectory();
        DemoCredentialRepository credentials = new DemoCredentialRepository(identities);
        DemoWebAuthnAdapter webAuthn = new DemoWebAuthnAdapter(
                identities, credentials, "localhost", "AISecurityForALL Demo", "http://localhost:8080");
        TamperEvidentAuditTrail audit = new TamperEvidentAuditTrail(clock);
        AccessGrantAuthorizer authorizer = new AccessGrantAuthorizer(store, clock);
        SecureBankingService banking = new SecureBankingService(authorizer, new EncryptedAccountStore(), audit);
        AccessRequestEngine engine = new AccessRequestEngine(
                identities, store, store, store, webAuthn, webAuthn,
                (identity, audience, resource, action, at) ->
                        "banking-api".equals(audience)
                                && "account:DEMO-0001".equals(resource)
                                && "balance:read".equals(action),
                clock, new SecureRandom(), Duration.ofSeconds(60), Duration.ofMinutes(2));
        DemoApiController controller = new DemoApiController(
                engine, banking, identities, webAuthn, audit,
                new AccessRequestRateLimiter(clock), "test-local-bootstrap-token");
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .addFilters(new SecurityHeadersFilter())
                .build();
    }

    @Test
    void exposesNoLoginRouteAndDeniesDirectBalanceReads() throws Exception {
        mockMvc.perform(get("/api/login")).andExpect(status().isNotFound());
        mockMvc.perform(get("/api/banking/accounts/DEMO-0001/balance"))
                .andExpect(status().isForbidden());
    }

    @Test
    void browserBindingCookieIsHttpOnlyAndSameSiteStrict() throws Exception {
        MvcResult result = mockMvc.perform(get("/api/demo/session"))
                .andExpect(status().isOk())
                .andReturn();

        String setCookie = result.getResponse().getHeader("Set-Cookie");
        assertNotNull(setCookie);
        assertTrue(setCookie.contains("AISF_DEMO_BINDING="));
        assertTrue(setCookie.contains("HttpOnly"));
        assertTrue(setCookie.contains("SameSite=Strict"));
        assertTrue(setCookie.contains("Path=/"));
    }

    @Test
    void requestReceiptDoesNotRevealWhetherIdentityIsPreEnrolled() throws Exception {
        jakarta.servlet.http.Cookie cookie =
                new jakarta.servlet.http.Cookie("AISF_DEMO_BINDING", "test-browser-binding-value");

        MvcResult known = mockMvc.perform(post("/api/access-requests")
                        .with(request -> { request.setRemoteAddr("192.0.2.10"); return request; })
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"opaqueIdentityHandle":"DEMO-CUSTOMER-001","deviceCredentialId":"not-enrolled"}
                                """))
                .andExpect(status().isOk())
                .andReturn();

        MvcResult unknown = mockMvc.perform(post("/api/access-requests")
                        .with(request -> { request.setRemoteAddr("192.0.2.10"); return request; })
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"opaqueIdentityHandle":"UNKNOWN-IDENTITY","deviceCredentialId":"not-enrolled"}
                                """))
                .andExpect(status().isOk())
                .andReturn();

        com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        String knownMessage = mapper.readTree(known.getResponse().getContentAsString()).get("message").asText();
        String unknownMessage = mapper.readTree(unknown.getResponse().getContentAsString()).get("message").asText();
        assertEquals(knownMessage, unknownMessage);
        assertFalse(knownMessage.isBlank());
    }
}
