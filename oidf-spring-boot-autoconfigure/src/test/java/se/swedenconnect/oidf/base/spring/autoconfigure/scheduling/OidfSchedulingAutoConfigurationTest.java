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
package se.swedenconnect.oidf.base.spring.autoconfigure.scheduling;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.OidfEntityAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.OidfPublishingAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.OidfPeerAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.OidfResolverAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.oidf.base.spring.scheduling.FederationJobScheduler;
import se.swedenconnect.security.credential.spring.autoconfigure.ConvertersAutoConfiguration;
import se.swedenconnect.security.credential.spring.autoconfigure.SpringCredentialBundlesAutoConfiguration;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link OidfSchedulingAutoConfiguration}.
 *
 * @author Martin Lindström
 */
class OidfSchedulingAutoConfigurationTest {

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withConfiguration(AutoConfigurations.of(SpringCredentialBundlesAutoConfiguration.class,
          ConvertersAutoConfiguration.class, OidfCoreAutoConfiguration.class, OidfTrustAutoConfiguration.class,
          OidfResolverAutoConfiguration.class, OidfEntityAutoConfiguration.class,
          OidfPublishingAutoConfiguration.class, OidfPeerAutoConfiguration.class,
          OidfSchedulingAutoConfiguration.class));

  @Test
  void noJobs() {
    this.runner.run(context -> {
      assertThat(context).hasSingleBean(FederationJobScheduler.class);
      assertThat(context.getBean(FederationJobScheduler.class).getJobs()).isEmpty();
    });
  }

  @Test
  void jobsWithIntervals() {
    this.runner.withPropertyValues(
            "oidf.entity.entity-id=https://rp.example.com",
            "oidf.entity.keys.credentials[0].pem.certificates=classpath:entity.crt",
            "oidf.entity.keys.credentials[0].pem.private-key=classpath:entity-key.pem",
            "oidf.entity.publishing.enabled=true",
            "oidf.entity.entity-configuration.refresh-interval=1h",
            "oidf.trust.contexts.sc.trusted-entities[0].entity-id=https://ta.example.com",
            "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + jwks(),
            "oidf.peers.registries.ops.entity-type=openid_provider",
            "oidf.peers.registries.ops.trust-context=sc",
            "oidf.peers.registries.ops.jobs.renew-interval=10m",
            "oidf.peers.registries.ops.jobs.static-peers-interval=1h")
        .run(context -> {
          assertThat(context).hasNotFailed();
          final FederationJobScheduler scheduler = context.getBean(FederationJobScheduler.class);
          assertThat(scheduler.getJobs()).extracting(FederationJobScheduler.Job::name)
              .containsExactly("entity-configuration:default", "peers:ops:renew", "peers:ops:static-peers");
          assertThat(scheduler.getJobs().get(1).interval()).isEqualTo(Duration.ofMinutes(10));
          assertThat(scheduler.isRunning()).isTrue();
        });
  }

  private static String jwks() {
    try {
      return new JWKSet(new ECKeyGenerator(Curve.P_256).keyID("ta-1").generate().toPublicJWK()).toString();
    }
    catch (final JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

}
