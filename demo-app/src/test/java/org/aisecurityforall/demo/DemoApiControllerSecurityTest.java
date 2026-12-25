package org.aisecurityforall.demo;

import org.aisecurityforall.access.AccessGrantAuthorizer;
import org.aisecurityforall.access.AccessRequestEngine;
import org.aisecurityforall.access.InMemoryAccessStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class DemoApiControllerSecurityTest {
    private static final String BINDING = "test-browser-binding-value";
    private MockMvc mockMvc;
    private InMemoryAccessStore store;

    @BeforeEach
    void setUp() {
        Clock clock = Clock.systemUTC();
        store = new InMemoryAccessStore();
        DemoIdentityDirectory identities = new DemoIdentityDirectory();
        DemoCredentialRepository credentials = new DemoCredentialRepository(identities);
        DemoWebAuthnAdapter webAuthn = new DemoWebAuthnAdapter(
                identities, credentials, "localhost", "AISecurityForALL Demo", "http://localhost:8080", clock);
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
                new AccessRequestRateLimiter(clock), clock, "test-local-bootstrap-token");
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
                new jakarta.servlet.http.Cookie("AISF_DEMO_BINDING", BINDING);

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

    @Test
    void approvedGrantIsDeliveredOnlyInAnHttpOnlyCookieAndNotInResponseBody() throws Exception {
        String requestHandle = "opaque-request-handle-for-test";
        String grantToken = "opaque-grant-token-for-test";
        Instant now = Instant.now();
        Instant expires = now.plus(Duration.ofMinutes(2));
        store.saveGrant(new AccessRequestEngine.AccessGrantRecord(
                hash(grantToken), "demo-customer-001", BINDING, "credential-001",
                "banking-api", "account:DEMO-0001", "balance:read", now, expires));
        store.saveRequest(new AccessRequestEngine.AccessRequestRecord(
                hash(requestHandle), BINDING, now, expires,
                Optional.of(new AccessRequestEngine.AccessGrant(grantToken, expires))));

        MvcResult poll = mockMvc.perform(get("/api/access-requests/" + requestHandle)
                        .cookie(new jakarta.servlet.http.Cookie("AISF_DEMO_BINDING", BINDING)))
                .andExpect(status().isOk())
                .andReturn();

        String body = poll.getResponse().getContentAsString();
        assertTrue(body.contains("APPROVED"));
        assertFalse(body.contains(grantToken));
        String setCookie = poll.getResponse().getHeader("Set-Cookie");
        assertNotNull(setCookie);
        assertTrue(setCookie.contains("AISF_DEMO_GRANT="));
        assertTrue(setCookie.contains("HttpOnly"));
        assertTrue(setCookie.contains("SameSite=Strict"));
        assertTrue(setCookie.contains("Path=/api/banking"));

        MvcResult balance = mockMvc.perform(get("/api/banking/accounts/DEMO-0001/balance")
                        .cookie(new jakarta.servlet.http.Cookie("AISF_DEMO_BINDING", BINDING),
                                new jakarta.servlet.http.Cookie("AISF_DEMO_GRANT", grantToken)))
                .andExpect(status().isOk())
                .andReturn();
        assertTrue(balance.getResponse().getContentAsString().contains("1250.75"));

        MvcResult wrongSessionRevoke = mockMvc.perform(post("/api/banking/grant/revoke")
                        .cookie(new jakarta.servlet.http.Cookie("AISF_DEMO_BINDING", "different-browser"),
                                new jakarta.servlet.http.Cookie("AISF_DEMO_GRANT", grantToken)))
                .andExpect(status().isOk())
                .andReturn();
        assertTrue(wrongSessionRevoke.getResponse().getContentAsString().contains("false"));

        mockMvc.perform(get("/api/banking/accounts/DEMO-0001/balance")
                        .cookie(new jakarta.servlet.http.Cookie("AISF_DEMO_BINDING", BINDING),
                                new jakarta.servlet.http.Cookie("AISF_DEMO_GRANT", grantToken)))
                .andExpect(status().isOk());

        MvcResult revoke = mockMvc.perform(post("/api/banking/grant/revoke")
                        .cookie(new jakarta.servlet.http.Cookie("AISF_DEMO_BINDING", BINDING),
                                new jakarta.servlet.http.Cookie("AISF_DEMO_GRANT", grantToken)))
                .andExpect(status().isOk())
                .andReturn();
        assertTrue(revoke.getResponse().getContentAsString().contains("true"));
        assertTrue(revoke.getResponse().getHeader("Set-Cookie").contains("Max-Age=0"));

        mockMvc.perform(get("/api/banking/accounts/DEMO-0001/balance")
                        .cookie(new jakarta.servlet.http.Cookie("AISF_DEMO_BINDING", BINDING),
                                new jakarta.servlet.http.Cookie("AISF_DEMO_GRANT", grantToken)))
                .andExpect(status().isForbidden());
    }

    @Test
    void contentSecurityPolicyBlocksInlineScriptsAndStyles() throws Exception {
        MvcResult result = mockMvc.perform(get("/api/demo/session"))
                .andExpect(status().isOk())
                .andReturn();

        String policy = result.getResponse().getHeader("Content-Security-Policy");
        assertNotNull(policy);
        assertTrue(policy.contains("script-src 'self'"));
        assertTrue(policy.contains("style-src 'self'"));
        assertTrue(policy.contains("frame-ancestors 'none'"));
        assertFalse(policy.contains("unsafe-inline"));
    }

    private static String hash(String value) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }
}
