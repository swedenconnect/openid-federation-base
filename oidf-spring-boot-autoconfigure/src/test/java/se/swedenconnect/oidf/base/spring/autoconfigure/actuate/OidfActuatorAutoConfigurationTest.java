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
package se.swedenconnect.oidf.base.spring.autoconfigure.actuate;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.Test;
import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.mock.env.MockEnvironment;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfContextAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.OidfEntityAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.OidfPublishingAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.monitor.OidfMonitorAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.OidfPeerAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.OidfResolverAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.security.credential.spring.autoconfigure.ConvertersAutoConfiguration;
import se.swedenconnect.security.credential.spring.autoconfigure.SpringCredentialBundlesAutoConfiguration;

import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link OidfActuatorAutoConfiguration} and the actuator support.
 *
 * @author Martin Lindström
 */
class OidfActuatorAutoConfigurationTest {

  private static final String TA = "https://ta.example.com";

  private static final String OP = "https://op.example.com";

  private static final String EXPOSE = "management.endpoints.web.exposure.include=*";

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withConfiguration(AutoConfigurations.of(SpringCredentialBundlesAutoConfiguration.class,
          ConvertersAutoConfiguration.class, OidfCoreAutoConfiguration.class, OidfTrustAutoConfiguration.class,
          OidfResolverAutoConfiguration.class, OidfEntityAutoConfiguration.class,
          OidfPublishingAutoConfiguration.class, OidfPeerAutoConfiguration.class, OidfContextAutoConfiguration.class,
          OidfMonitorAutoConfiguration.class, OidfActuatorAutoConfiguration.class));

  private final String[] everything = {
      "oidf.entity.entity-id=https://rp.example.com",
      "oidf.entity.keys.credentials[0].pem.certificates=classpath:entity.crt",
      "oidf.entity.keys.credentials[0].pem.private-key=classpath:entity-key.pem",
      "oidf.entity.keys.credentials[0].pem.key-id=rp-1",
      "oidf.entity.publishing.enabled=true",
      "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
      "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + jwks(),
      "oidf.resolver.resolvers[0].entity-id=https://resolver.example.com",
      "oidf.resolver.resolvers[0].jwks=" + jwks(),
      "oidf.peers.registries.ops.entity-type=openid_provider",
      "oidf.peers.registries.ops.trust-context=sc",
      "oidf.peers.registries.ops.static-peers[0].entity-id=" + OP,
      "oidf.peers.registries.ops.static-peers[0].metadata[0].entity-type=openid_provider",
      "oidf.peers.registries.ops.static-peers[0].metadata[0].json={\"issuer\": \"" + OP + "\"}"
  };

  @Test
  void nothingConfigured() {
    this.runner.run(context -> assertThat(context).hasNotFailed()
        .hasSingleBean(FederationServicesHealthIndicator.class)
        .hasSingleBean(OidfInfoContributor.class)
        .doesNotHaveBean(EntityConfigurationHealthIndicator.class)
        .doesNotHaveBean(ResolversHealthIndicator.class)
        .doesNotHaveBean(PeersHealthIndicator.class)
        .doesNotHaveBean(OidfPeersEndpoint.class)
        .doesNotHaveBean(OidfEntityConfigurationEndpoint.class));
  }

  @Test
  void healthIndicators() {
    this.runner.withPropertyValues(this.everything).run(context -> {
      assertThat(context).hasNotFailed();
      assertThat(health(context.getBean(FederationServicesHealthIndicator.class)).getStatus()).isEqualTo(Status.UP);

      final Health entityConfiguration = health(context.getBean(EntityConfigurationHealthIndicator.class));
      assertThat(entityConfiguration.getStatus()).isEqualTo(Status.UP);
      assertThat(entityConfiguration.getDetails()).containsKey("entities");

      final Health resolvers = health(context.getBean(ResolversHealthIndicator.class));
      assertThat(resolvers.getStatus()).isEqualTo(Status.UP);
      assertThat(resolvers.getDetails().toString()).contains("https://resolver.example.com")
          .contains("configured-keys=true");

      final Health peers = health(context.getBean(PeersHealthIndicator.class));
      assertThat(peers.getStatus()).isEqualTo(Status.UP);
      assertThat(peers.getDetails().toString()).contains("ops").contains("retained=0");
    });
    this.runner.withPropertyValues(this.everything)
        .withPropertyValues("management.health.oidf-peers.enabled=false")
        .run(context -> assertThat(context).doesNotHaveBean(PeersHealthIndicator.class));
  }

  @Test
  void entityConfigurationBeforeAndAfterSigning() {
    this.runner.withPropertyValues(this.everything).run(context -> {
      final EntityConfigurationHealthIndicator indicator = context.getBean(EntityConfigurationHealthIndicator.class);
      final Health before = health(indicator);
      assertThat(before.getStatus()).isEqualTo(Status.UP);
      assertThat(before.getDetails().toString()).contains("not-signed-yet=true");

      Objects.requireNonNull(context.getBean(FederationEntity.class).getProvider()).get();
      final Health after = health(indicator);
      assertThat(after.getStatus()).isEqualTo(Status.UP);
      assertThat(after.getDetails().toString()).doesNotContain("not-signed-yet").contains("signing-key-id=rp-1");
    });
  }

  @Test
  void infoContributor() {
    this.runner.withPropertyValues(this.everything).run(context -> {
      final Info.Builder builder = new Info.Builder();
      context.getBean(OidfInfoContributor.class).contribute(builder);
      @SuppressWarnings("unchecked") final Map<String, Object> info =
          (Map<String, Object>) builder.build().getDetails().get(OidfInfoContributor.KEY);
      assertThat(info).containsKeys("entities", "trust-contexts", "resolvers", "peer-registries");
      assertThat(info.get("trust-contexts").toString()).contains(TA);
    });
  }

  @Test
  void peersEndpoint() {
    this.runner.withPropertyValues(this.everything).withPropertyValues(EXPOSE).run(context -> {
      final OidfPeersEndpoint endpoint = context.getBean(OidfPeersEndpoint.class);
      assertThat(endpoint.registries()).containsOnlyKeys("ops");
      assertThat(endpoint.registry("other", null)).isNull();
      final Map<String, Object> peer = Objects.requireNonNull(endpoint.registry("ops", OP));
      assertThat(peer).containsEntry("state", "valid").containsEntry("source", "configured");
      assertThat(endpoint.registry("ops", "https://unknown.example.com")).isNull();
      assertThat(endpoint.refresh("other", OP)).isNull();
    });
  }

  @Test
  void entityConfigurationEndpoint() {
    this.runner.withPropertyValues(this.everything).withPropertyValues(EXPOSE).run(context -> {
      final OidfEntityConfigurationEndpoint endpoint = context.getBean(OidfEntityConfigurationEndpoint.class);
      assertThat(endpoint.entities()).containsOnlyKeys("default");
      assertThat(endpoint.entity("other")).isNull();
      final Map<String, Object> renewed = Objects.requireNonNull(endpoint.renew("default"));
      assertThat(renewed).containsEntry("entity-id", "https://rp.example.com").containsKey("expires-at")
          .containsEntry("signing-key-id", "rp-1");
    });
  }

  @Test
  void statusDefaults() {
    final MockEnvironment environment = new MockEnvironment();
    new HealthStatusEnvironmentPostProcessor().postProcessEnvironment(environment, null);
    assertThat(environment.getProperty(HealthStatusEnvironmentPostProcessor.STATUS_ORDER_PROPERTY))
        .isEqualTo(HealthStatusEnvironmentPostProcessor.DEFAULT_STATUS_ORDER);

    final MockEnvironment off = new MockEnvironment().withProperty("oidf.health.status-defaults", "false");
    new HealthStatusEnvironmentPostProcessor().postProcessEnvironment(off, null);
    assertThat(off.getProperty(HealthStatusEnvironmentPostProcessor.STATUS_ORDER_PROPERTY)).isNull();

    final MockEnvironment own = new MockEnvironment()
        .withProperty(HealthStatusEnvironmentPostProcessor.STATUS_ORDER_PROPERTY, "DOWN,UP");
    new HealthStatusEnvironmentPostProcessor().postProcessEnvironment(own, null);
    assertThat(own.getProperty(HealthStatusEnvironmentPostProcessor.STATUS_ORDER_PROPERTY)).isEqualTo("DOWN,UP");
  }

  private static Health health(final org.springframework.boot.health.contributor.HealthIndicator indicator) {
    return Objects.requireNonNull(indicator.health(true));
  }

  private static String jwks() {
    try {
      return new JWKSet(new ECKeyGenerator(Curve.P_256).keyID("k-1").generate().toPublicJWK()).toString();
    }
    catch (final JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

}
