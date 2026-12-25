package org.aisecurityforall.demo;

import org.aisecurityforall.access.AccessGrantAuthorizer;
import org.aisecurityforall.access.AccessRequestEngine;
import org.aisecurityforall.access.InMemoryAccessStore;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;

@Configuration
public class DemoConfiguration {
    @Bean InMemoryAccessStore accessStore() { return new InMemoryAccessStore(); }
    @Bean Clock systemClock() { return Clock.systemUTC(); }

    @Bean
    AccessRequestEngine accessRequestEngine(DemoIdentityDirectory identities, InMemoryAccessStore store,
                                            DemoWebAuthnAdapter webAuthn, Clock clock) {
        AccessRequestEngine.AccessPolicy policy = (identity, audience, resource, action, evaluatedAt) ->
                "banking-api".equals(audience)
                        && "account:DEMO-0001".equals(resource)
                        && "balance:read".equals(action);
        return new AccessRequestEngine(
                identities, store, store, store, webAuthn, webAuthn, policy,
                clock, new SecureRandom(), Duration.ofSeconds(60), Duration.ofMinutes(2));
    }

    @Bean AccessGrantAuthorizer accessGrantAuthorizer(InMemoryAccessStore store, Clock clock) {
        return new AccessGrantAuthorizer(store, clock);
    }
}
