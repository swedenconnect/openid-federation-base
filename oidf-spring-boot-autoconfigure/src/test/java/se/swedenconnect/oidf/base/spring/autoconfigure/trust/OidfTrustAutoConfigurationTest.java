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
package se.swedenconnect.oidf.base.spring.autoconfigure.trust;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TrustedEntity;
import se.swedenconnect.oidf.base.trust.resolution.EntityResolver;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;
import se.swedenconnect.security.credential.spring.autoconfigure.ConvertersAutoConfiguration;

import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link OidfTrustAutoConfiguration}.
 *
 * @author Martin Lindström
 */
class OidfTrustAutoConfigurationTest {

  private static final String TA = "https://ta.example.com";

  private static final String OTHER_TA = "https://other-ta.example.com";

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withConfiguration(AutoConfigurations.of(ConvertersAutoConfiguration.class, OidfCoreAutoConfiguration.class,
          OidfTrustAutoConfiguration.class));

  private final String jwks = jwks();

  @Test
  void noContexts() {
    this.runner.run(context -> assertThat(context).hasSingleBean(TrustChainValidator.class)
        .hasSingleBean(EntityResolver.class)
        .doesNotHaveBean(EntityTrust.class));
  }

  @Test
  void oneContext() {
    this.runner.withPropertyValues(
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
            "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + this.jwks,
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].kid=cert-key",
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].certificate=classpath:trust-anchor.crt",
            "oidf.trust.contexts.sc.trusted-entities[1].entity-id=" + OTHER_TA,
            "oidf.trust.contexts.sc.trusted-entities[1].jwks-resource=classpath:trust-anchor.crt",
            "oidf.trust.contexts.sc.trusted-entities[1].keys[0].kid=public-key",
            "oidf.trust.contexts.sc.trusted-entities[1].keys[0].public-key=classpath:trust-anchor-key.pem")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.trust.contexts.sc.trusted-entities[1].jwks-resource: not a JWK Set"));

    this.runner.withPropertyValues(
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
            "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + this.jwks,
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].kid=cert-key",
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].certificate=classpath:trust-anchor.crt",
            "oidf.trust.contexts.sc.trusted-entities[1].entity-id=" + OTHER_TA,
            "oidf.trust.contexts.sc.trusted-entities[1].keys[0].kid=public-key",
            "oidf.trust.contexts.sc.trusted-entities[1].keys[0].public-key=classpath:trust-anchor-key.pem")
        .run(context -> {
          assertThat(context).hasSingleBean(EntityTrust.class);
          final EntityTrust trust = context.getBean("oidf.trust.contexts.sc", EntityTrust.class);
          assertThat(trust.getName()).isEqualTo("sc");
          final TrustedEntity ta = Objects.requireNonNull(trust.getTrustedEntity(new EntityID(TA)));
          assertThat(ta.getKeys().getKeys()).extracting(JWK::getKeyID).containsExactly("ta-1", "cert-key");
          final TrustedEntity other = Objects.requireNonNull(trust.getTrustedEntity(new EntityID(OTHER_TA)));
          assertThat(other.getKeys().getKeyByKeyId("public-key")).isNotNull();
        });
  }

  @Test
  void primaryContext() {
    this.runner.withPropertyValues(
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
            "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + this.jwks,
            "oidf.trust.contexts.sandbox.primary=yes",
            "oidf.trust.contexts.sandbox.trusted-entities[0].entity-id=" + OTHER_TA,
            "oidf.trust.contexts.sandbox.trusted-entities[0].jwks=" + this.jwks)
        .run(context -> {
          assertThat(context.getBeansOfType(EntityTrust.class)).hasSize(2);
          assertThat(context.getBean(EntityTrust.class).getName()).isEqualTo("sandbox");
        });
    this.runner.withPropertyValues(
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
            "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + this.jwks,
            "oidf.trust.contexts.sandbox.trusted-entities[0].entity-id=" + OTHER_TA,
            "oidf.trust.contexts.sandbox.trusted-entities[0].jwks=" + this.jwks)
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.trust.contexts: several trust contexts and none is primary"));
    this.runner.withPropertyValues(
            "oidf.trust.contexts.sc.primary=true",
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
            "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + this.jwks,
            "oidf.trust.contexts.sandbox.primary=true",
            "oidf.trust.contexts.sandbox.trusted-entities[0].entity-id=" + OTHER_TA,
            "oidf.trust.contexts.sandbox.trusted-entities[0].jwks=" + this.jwks)
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("several trust contexts are primary"));
  }

  @Test
  void invalidContexts() {
    this.runner.withPropertyValues("oidf.trust.contexts.sc.primary=true")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining(
                "oidf.trust.contexts.sc.trusted-entities must not be empty"));
    this.runner.withPropertyValues(
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=http://ta.example.com",
            "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + this.jwks)
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining(
                "oidf.trust.contexts.sc.trusted-entities[0].entity-id is not a valid entity identifier"));
    this.runner.withPropertyValues("oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA)
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.trust.contexts.sc.trusted-entities[0] has no keys"));
    this.runner.withPropertyValues(
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].kid=both",
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].certificate=classpath:trust-anchor.crt",
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].public-key=classpath:trust-anchor-key.pem")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.trust.contexts.sc.trusted-entities[0].keys[0] must have either"));
    this.runner.withPropertyValues(
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].certificate=classpath:trust-anchor.crt")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.trust.contexts.sc.trusted-entities[0].keys[0].kid is required"));
  }

  @Test
  void resolution() {
    this.runner.withPropertyValues(
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
            "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + this.jwks,
            "oidf.trust.resolution.max-path-length=3",
            "oidf.trust.resolution.max-requests=50",
            "oidf.trust.resolution.trust-mark-status.lifetime-limit=1d",
            "oidf.trust.resolution.trust-mark-fetch[0].type=https://tm.example.com/type",
            "oidf.trust.resolution.trust-mark-fetch[0].issuer=https://tmi.example.com",
            "oidf.trust.resolution.trust-mark-fetch[0].when-presented=renew",
            "oidf.trust.resolution.additional-trust-mark-issuers[0].type=https://tm.example.com/type",
            "oidf.trust.resolution.additional-trust-mark-issuers[0].issuers[0]=https://tmi.example.com")
        .run(context -> {
          assertThat(context).hasNotFailed();
          final EntityResolver resolver = context.getBean(EntityResolver.class);
          final EntityTrust trust = context.getBean(EntityTrust.class);
          assertThat(resolver.buildOptions(trust).getMaxPathLength()).isEqualTo(3);
          assertThat(resolver.buildOptions(trust).getMaxRequests()).isEqualTo(50);
        });
    this.runner.withPropertyValues("oidf.trust.resolution.max-requests=0")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.trust.resolution: maxRequests"));
    this.runner.withPropertyValues("oidf.trust.resolution.trust-mark-fetch[0].issuer=https://tmi.example.com")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.trust.resolution.trust-mark-fetch[0].type is required"));
    this.runner.withPropertyValues("oidf.trust.resolution.additional-trust-mark-issuers[0].type=t",
            "oidf.trust.resolution.additional-trust-mark-issuers[0].issuers[0]=not a url")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.trust.resolution.additional-trust-mark-issuers[0].issuers[0]"));
  }

  private static String jwks() {
    try {
      final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("ta-1").generate();
      return new JWKSet(key.toPublicJWK()).toString();
    }
    catch (final JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

}
