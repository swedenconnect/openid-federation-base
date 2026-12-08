/*
 * Copyright 2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.oidf.base.spring.autoconfigure.resolver;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.JwksFetcher;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.oidf.base.trust.resolution.FederationResolverClient;
import se.swedenconnect.oidf.base.trust.resolution.ResolverTrustManager;
import se.swedenconnect.security.credential.spring.autoconfigure.ConvertersAutoConfiguration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link OidfResolverAutoConfiguration}.
 *
 * @author Martin Lindström
 */
class OidfResolverAutoConfigurationTest {

  private static final String TA = "https://ta.example.com";

  private static final String RESOLVER = "https://resolver.example.com";

  private final String jwks = jwks();

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withConfiguration(AutoConfigurations.of(ConvertersAutoConfiguration.class, OidfCoreAutoConfiguration.class,
          OidfTrustAutoConfiguration.class, OidfResolverAutoConfiguration.class))
      .withBean(FederationClient.class, OidfResolverAutoConfigurationTest::unavailableClient)
      .withPropertyValues(
          "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
          "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + this.jwks);

  @Test
  void noResolvers() {
    this.runner.run(context -> assertThat(context).hasNotFailed()
        .doesNotHaveBean(ResolverTrustManager.class)
        .doesNotHaveBean(FederationResolverClient.class));
  }

  @Test
  void configuredKeys() {
    this.runner.withPropertyValues(
            "oidf.resolver.resolvers[0].entity-id=" + RESOLVER,
            "oidf.resolver.resolvers[0].trust-contexts[0]=sc",
            "oidf.resolver.resolvers[0].jwks=" + this.jwks)
        .run(context -> assertThat(context).hasNotFailed()
            .hasSingleBean(ResolverTrustManager.class)
            .hasSingleBean(FederationResolverClient.class));
  }

  @Test
  void unknownContext() {
    this.runner.withPropertyValues(
            "oidf.resolver.resolvers[0].entity-id=" + RESOLVER,
            "oidf.resolver.resolvers[0].trust-contexts[0]=other",
            "oidf.resolver.resolvers[0].jwks=" + this.jwks)
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining(
                "oidf.resolver.resolvers[0].trust-contexts[0] is 'other', which is not in oidf.trust.contexts"));
  }

  @Test
  void keysNotObtained() {
    this.runner.withPropertyValues(
            "oidf.resolver.resolvers[0].entity-id=" + RESOLVER,
            "oidf.resolver.resolvers[0].trust-contexts[0]=sc")
        .run(context -> assertThat(context).hasNotFailed());
    this.runner.withPropertyValues(
            "oidf.resolver.resolvers[0].entity-id=" + RESOLVER,
            "oidf.resolver.resolvers[0].trust-contexts[0]=sc",
            "oidf.resolver.fail-on-startup-error=true")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("The keys of the resolver " + RESOLVER + " in 'sc' could not be obtained"));
    this.runner.withPropertyValues(
            "oidf.resolver.resolvers[0].entity-id=" + RESOLVER,
            "oidf.resolver.resolvers[0].trust-contexts[0]=sc",
            "oidf.resolver.load-keys-at-startup=false",
            "oidf.resolver.fail-on-startup-error=true")
        .run(context -> assertThat(context).hasNotFailed());
  }

  @Test
  void invalidResolver() {
    this.runner.withPropertyValues("oidf.resolver.resolvers[0].entity-id=http://resolver.example.com")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.resolver.resolvers[0].entity-id"));
    this.runner.withPropertyValues("oidf.resolver.resolvers[0].trust-contexts[0]=sc")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.resolver.resolvers[0].entity-id is required"));
    this.runner.withPropertyValues(
            "oidf.resolver.resolvers[0].entity-id=" + RESOLVER,
            "oidf.resolver.resolvers[0].keys[0].kid=key-1")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining(
                "oidf.resolver.resolvers[0].keys[0] must have either a certificate or a public key"));
  }

  private static FederationClient unavailableClient() {
    return Mockito.mock(FederationClient.class, Mockito.withSettings()
        .extraInterfaces(JwksFetcher.class)
        .defaultAnswer(invocation -> {
          throw new FederationFetchException(FetchError.connectionError("unavailable"));
        }));
  }

  private static String jwks() {
    try {
      return new JWKSet(new ECKeyGenerator(Curve.P_256).keyID("key-1").generate().toPublicJWK()).toString();
    }
    catch (final JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

}
