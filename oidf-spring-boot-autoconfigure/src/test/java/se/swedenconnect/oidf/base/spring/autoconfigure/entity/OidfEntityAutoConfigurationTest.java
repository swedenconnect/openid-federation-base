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
package se.swedenconnect.oidf.base.spring.autoconfigure.entity;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.publish.EntityConfigurationEndpoint;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.publish.EntityConfigurationResponse;
import se.swedenconnect.oidf.base.publish.MetadataFactory;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationContextManager;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfContextAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.oidf.base.spring.client.RestClientFederationClient;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.security.credential.spring.autoconfigure.ConvertersAutoConfiguration;
import se.swedenconnect.security.credential.spring.autoconfigure.SpringCredentialBundlesAutoConfiguration;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link OidfEntityAutoConfiguration}, {@link OidfPublishingAutoConfiguration} and
 * {@link OidfContextAutoConfiguration}.
 *
 * @author Martin Lindström
 */
class OidfEntityAutoConfigurationTest {

  private static final String RP = "https://rp.example.com";

  private static final String OP = "https://op.example.com";

  private static final AutoConfigurations CONFIGURATIONS = AutoConfigurations.of(
      SpringCredentialBundlesAutoConfiguration.class, ConvertersAutoConfiguration.class,
      OidfCoreAutoConfiguration.class, OidfTrustAutoConfiguration.class, OidfEntityAutoConfiguration.class,
      OidfPublishingAutoConfiguration.class, OidfContextAutoConfiguration.class);

  private final ApplicationContextRunner runner = new ApplicationContextRunner().withConfiguration(CONFIGURATIONS);

  @Test
  void oneEntity() {
    this.runner.withPropertyValues(entity("oidf.entity", RP)).run(context -> {
      assertThat(context).hasNotFailed()
          .hasSingleBean(FederationEntity.class)
          .hasSingleBean(FederationEntityKeys.class)
          .doesNotHaveBean(EntityConfigurationProvider.class)
          .doesNotHaveBean(EntityConfigurationEndpoint.class);
      final FederationEntity entity = context.getBean("oidf.entities.default", FederationEntity.class);
      assertThat(entity.getName()).isEqualTo("default");
      assertThat(entity.getEntityId().getValue()).isEqualTo(RP);
      assertThat(entity.getKeys().getSigningKeyId()).isEqualTo("rp-1");
      assertThat(entity.getTemplate().getMetadata().get(EntityType.FEDERATION_ENTITY))
          .containsEntry("organization_name", "Example");
      assertThat(entity.getClient()).isNull();
      assertThat(entity.updateTemplate()).isFalse();
      assertThat(context.getBean(FederationClient.class)).isInstanceOf(RestClientFederationClient.class);
      assertThat(context.getBean(FederationContextManager.class).getEntity("default")).isSameAs(entity);
    });
  }

  @Test
  void contextManager() {
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.trust.contexts.sc.trusted-entities[0].entity-id=https://ta.example.com",
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].kid=ta-1",
            "oidf.trust.contexts.sc.trusted-entities[0].keys[0].certificate=classpath:trust-anchor.crt")
        .run(context -> {
          final FederationContextManager manager = context.getBean(FederationContextManager.class);
          assertThat(manager.getTrustContexts()).containsOnlyKeys("sc");
          assertThat(manager.getTrustContext("sc")).isSameAs(context.getBean(EntityTrust.class));
          assertThat(manager.getTrustContext("other")).isNull();
          assertThat(manager.getEntity("other")).isNull();
        });
  }

  @Test
  void publishing() {
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.entity.publishing.enabled=true", "oidf.entity.publishing.cache-control=no-store")
        .run(context -> {
          assertThat(context).hasNotFailed().hasSingleBean(EntityConfigurationProvider.class)
              .doesNotHaveBean(FilterRegistrationBean.class);
          final EntityConfigurationResponse response = Objects.requireNonNull(
              context.getBean(EntityConfigurationEndpoint.class).handle("GET", "/.well-known/openid-federation"));
          assertThat(response.status()).isEqualTo(200);
          assertThat(response.headers()).containsEntry("Cache-Control", "no-store");
          assertThat(response.body()).isNotBlank();
        });
    new WebApplicationContextRunner().withConfiguration(CONFIGURATIONS)
        .withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.entity.publishing.enabled=true")
        .run(context -> assertThat(context.getBean(FilterRegistrationBean.class).isEnabled()).isTrue());
    new WebApplicationContextRunner().withConfiguration(CONFIGURATIONS)
        .withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.entity.publishing.enabled=true", "oidf.publishing.register-filter=false")
        .run(context -> assertThat(context.getBean(FilterRegistrationBean.class).isEnabled()).isFalse());
  }

  @Test
  void clientAuthentication() {
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.entity.client-authentication=true")
        .run(context -> {
          final FederationEntity entity = context.getBean(FederationEntity.class);
          assertThat(entity.getClient()).isNotNull();
          assertThat(context.getBean(FederationClient.class)).isSameAs(entity.getClient());
          assertThat(context.getBean("oidf.entities.default.client")).isSameAs(entity.getClient());
        });
  }

  @Test
  void severalEntities() {
    this.runner.withPropertyValues(entity("oidf.entities.op", OP))
        .withPropertyValues(entity("oidf.entities.rp", RP))
        .withPropertyValues("oidf.entities.op.primary=true", "oidf.entities.rp.client-authentication=true")
        .run(context -> {
          assertThat(context).hasNotFailed();
          assertThat(context.getBean(FederationEntity.class).getName()).isEqualTo("op");
          assertThat(context.getBean(FederationClient.class)).isInstanceOf(RestClientFederationClient.class);
          assertThat(context.getBean(FederationContextManager.class).getEntities()).containsOnlyKeys("op", "rp");
        });
    this.runner.withPropertyValues(entity("oidf.entities.op", OP))
        .withPropertyValues(entity("oidf.entities.rp", RP))
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.entities: several entities and none is primary"));
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues(entity("oidf.entities.op", OP))
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.entity and oidf.entities cannot both be given"));
  }

  @Test
  void metadataFactory() {
    final AtomicReference<Map<String, Object>> metadata =
        new AtomicReference<>(Map.of("client_registration_types", java.util.List.of("automatic")));
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.entity.publishing.enabled=true",
            "oidf.entity.entity-configuration.metadata[1].entity-type=openid_relying_party",
            "oidf.entity.entity-configuration.metadata[1].factory=rpMetadataFactory")
        .withBean("rpMetadataFactory", MetadataFactory.class, () -> metadata::get)
        .run(context -> {
          final FederationEntity entity = context.getBean(FederationEntity.class);
          assertThat(entity.getTemplate().getMetadata().get(EntityType.OPENID_RELYING_PARTY))
              .containsKey("client_registration_types");
          assertThat(entity.updateTemplate()).isFalse();
          metadata.set(Map.of("client_registration_types", java.util.List.of("explicit")));
          assertThat(entity.updateTemplate()).isTrue();
          assertThat(Objects.requireNonNull(entity.getProvider()).get().getClaimsSet().getMetadata(
              EntityType.OPENID_RELYING_PARTY).toString()).contains("explicit");
        });
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.entity.entity-configuration.metadata[1].entity-type=openid_relying_party",
            "oidf.entity.entity-configuration.metadata[1].factory=missing")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.entity.entity-configuration.metadata[1].factory names no MetadataFactory"));
  }

  @Test
  void retiredKeys() {
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues(
            "oidf.entity.keys.retired-keys[0].kid=old-1",
            "oidf.entity.keys.retired-keys[0].certificate=classpath:retired.crt",
            "oidf.entity.keys.retired-keys[0].expires-at=2025-01-01T00:00:00Z",
            "oidf.entity.keys.retired-keys[0].revoked-at=2025-01-01T00:00:00Z",
            "oidf.entity.keys.retired-keys[0].revocation-reason=compromised")
        .run(context -> {
          final JWK retired = Objects.requireNonNull(
              context.getBean(FederationEntityKeys.class).getHistoricalKeys().getKeyByKeyId("old-1"));
          assertThat(retired.getExpirationTime()).isNotNull();
          assertThat(Objects.requireNonNull(retired.getKeyRevocation()).getReason().getValue())
              .isEqualTo("compromised");
        });
  }

  @Test
  void invalidSettings() {
    this.runner.withPropertyValues("oidf.entity.entity-id=" + RP)
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.entity.keys.credentials must not be empty"));
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.entity.entity-configuration.metadata[0].factory=other")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
            "oidf.entity.entity-configuration.metadata[0] must have exactly one of factory, json and json-resource"));
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.entity.publishing.enabled=true", "oidf.entity.publishing.path=well-known")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.entity.publishing.path must start with /"));
    this.runner.withPropertyValues(entity("oidf.entity", RP))
        .withPropertyValues("oidf.entity.keys.retired-keys[0].kid=old-1",
            "oidf.entity.keys.retired-keys[0].certificate=classpath:retired.crt")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.entity.keys.retired-keys[0].expires-at is required"));
  }

  private static String[] entity(final String property, final String entityId) {
    return new String[] {
        property + ".entity-id=" + entityId,
        property + ".keys.credentials[0].pem.certificates=classpath:entity.crt",
        property + ".keys.credentials[0].pem.private-key=classpath:entity-key.pem",
        property + ".keys.credentials[0].pem.key-id=" + (entityId.equals(RP) ? "rp-1" : "op-1"),
        property + ".entity-configuration.metadata[0].entity-type=federation_entity",
        property + ".entity-configuration.metadata[0].json={\"organization_name\": \"Example\"}"
    };
  }

}
