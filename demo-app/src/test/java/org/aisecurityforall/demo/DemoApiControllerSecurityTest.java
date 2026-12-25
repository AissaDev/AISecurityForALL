package org.aisecurityforall.demo;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = DemoApplication.class)
@AutoConfigureMockMvc
class DemoApiControllerSecurityTest {
    @Autowired
    private MockMvc mockMvc;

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
        String binding = "test-browser-binding-that-is-not-an-authentication-factor";
        Cookie cookie = new Cookie("AISF_DEMO_BINDING", binding);

        MvcResult known = mockMvc.perform(post("/api/access-requests")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"opaqueIdentityHandle":"DEMO-CUSTOMER-001","deviceCredentialId":"not-enrolled"}
                                """))
                .andExpect(status().isOk())
                .andReturn();

        MvcResult unknown = mockMvc.perform(post("/api/access-requests")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"opaqueIdentityHandle":"UNKNOWN-IDENTITY","deviceCredentialId":"not-enrolled"}
                                """))
                .andExpect(status().isOk())
                .andReturn();

        String knownBody = known.getResponse().getContentAsString();
        String unknownBody = unknown.getResponse().getContentAsString();
        String knownMessage = com.jayway.jsonpath.JsonPath.read(knownBody, "$.message");
        String unknownMessage = com.jayway.jsonpath.JsonPath.read(unknownBody, "$.message");
        assertEquals(knownMessage, unknownMessage);
        assertTrue(knownMessage.contains("If the supplied identity is eligible"));
    }
}
