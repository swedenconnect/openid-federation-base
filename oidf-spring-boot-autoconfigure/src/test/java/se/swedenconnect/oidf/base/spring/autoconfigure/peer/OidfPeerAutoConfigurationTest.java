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
package se.swedenconnect.oidf.base.spring.autoconfigure.peer;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationContextManager;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfContextAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.OidfEntityAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.OidfResolverAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerJobs;
import se.swedenconnect.oidf.base.trust.peer.PeerData;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.oidf.base.trust.peer.PeerRegistry;
import se.swedenconnect.oidf.base.trust.peer.PeerState;
import se.swedenconnect.oidf.base.trust.peer.PeerValidation;
import se.swedenconnect.oidf.base.trust.peer.PeerValidator;
import se.swedenconnect.oidf.base.trust.peer.store.InMemoryPeerStore;
import se.swedenconnect.oidf.base.trust.peer.store.PeerStore;
import se.swedenconnect.security.credential.spring.autoconfigure.ConvertersAutoConfiguration;

import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link OidfPeerAutoConfiguration}.
 *
 * @author Martin Lindström
 */
class OidfPeerAutoConfigurationTest {

  private static final String TA = "https://ta.example.com";

  private static final String OP = "https://op.example.com";

  private static final String REGISTRY = "oidf.peers.registries.ops";

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withConfiguration(AutoConfigurations.of(ConvertersAutoConfiguration.class, OidfCoreAutoConfiguration.class,
          OidfTrustAutoConfiguration.class, OidfResolverAutoConfiguration.class, OidfEntityAutoConfiguration.class,
          OidfPeerAutoConfiguration.class, OidfContextAutoConfiguration.class))
      .withPropertyValues(
          "oidf.trust.contexts.sc.trusted-entities[0].entity-id=" + TA,
          "oidf.trust.contexts.sc.trusted-entities[0].jwks=" + jwks(),
          REGISTRY + ".entity-type=openid_provider",
          REGISTRY + ".trust-context=sc");

  @Test
  void oneRegistry() {
    this.runner.run(context -> {
      assertThat(context).hasNotFailed()
          .hasSingleBean(PeerRegistry.class)
          .hasSingleBean(FederationPeerJobs.class)
          .hasSingleBean(ConfiguredPeerRegistry.class);
      final PeerRegistry registry = context.getBean("oidf.peers.ops", PeerRegistry.class);
      assertThat(registry.getFederationSource()).isNotNull();
      assertThat(context.getBean(FederationContextManager.class).getPeerRegistry("ops")).isSameAs(registry);
      assertThat(context.getBean(ConfiguredPeerRegistry.class).getName()).isEqualTo("ops");
    });
  }

  @Test
  void settings() {
    this.runner.withPropertyValues(
            REGISTRY + ".trust-anchors[0]=" + TA,
            REGISTRY + ".cache-file=target/peers-ops.json",
            REGISTRY + ".settings.retry-delay=10s",
            REGISTRY + ".update-strategy.interval=1h",
            REGISTRY + ".filter.allow-list[0]=" + OP,
            REGISTRY + ".filter.block-list[0]=https://bad.example.com",
            REGISTRY + ".filter.trust-mark-groups[0].types[0]=https://tm.example.com/a",
            REGISTRY + ".filter.trust-chain-through=" + TA,
            REGISTRY + ".discovery.listings[0].entity-id=" + TA,
            REGISTRY + ".discovery.listings[0].max-depth=2",
            REGISTRY + ".discovery.trust-marked[0].issuer=https://tmi.example.com",
            REGISTRY + ".discovery.trust-marked[0].type=https://tm.example.com/a",
            REGISTRY + ".jobs.renew-interval=10m")
        .run(context -> {
          assertThat(context).hasNotFailed();
          final ConfiguredPeerRegistry configured = context.getBean(ConfiguredPeerRegistry.class);
          assertThat(configured.getSchedule().getRenewInterval()).hasMinutes(10);
          assertThat(configured.getSchedule().getDiscoverInterval()).isNull();
        });
  }

  @Test
  void staticPeers() {
    this.runner.withPropertyValues(
            REGISTRY + ".static-peers[0].entity-id=" + OP,
            REGISTRY + ".static-peers[0].metadata[0].entity-type=openid_provider",
            REGISTRY + ".static-peers[0].metadata[0].json={\"issuer\": \"" + OP + "\"}",
            REGISTRY + ".static-peers[1].entity-id=https://op2.example.com",
            REGISTRY + ".static-peers[1].metadata-uri=https://op2.example.com/.well-known/openid-configuration")
        .run(context -> {
          final PeerRecord peer =
              Objects.requireNonNull(context.getBean(PeerRegistry.class).get(new EntityID(OP)));
          assertThat(peer.getState()).isEqualTo(PeerState.VALID);
          assertThat(peer.getSource()).isEqualTo("configured");
          assertThat(Objects.requireNonNull(peer.getMetadata()).getMetadata(EntityType.OPENID_PROVIDER))
              .containsEntry("issuer", OP);
        });
    this.runner.withPropertyValues(
            REGISTRY + ".static-peers[0].entity-id=" + OP,
            REGISTRY + ".static-peers[0].metadata[0].entity-type=openid_provider",
            REGISTRY + ".static-peers[0].metadata[0].json={\"signed_jwks_uri\": \"" + OP + "/jwks.jose\"}")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
            REGISTRY + ".static-peers[0].metadata[0] has a signed_jwks_uri"));
    this.runner.withPropertyValues(REGISTRY + ".static-peers[0].entity-id=" + OP)
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
            REGISTRY + ".static-peers[0] must have either metadata or metadata-uri"));
  }

  @Test
  void customizer() {
    final PeerValidator validator = (candidate, previous) -> PeerValidation.valid(new Scopes("openid"));
    this.runner.withPropertyValues(
            REGISTRY + ".static-peers[0].entity-id=" + OP,
            REGISTRY + ".static-peers[0].metadata[0].entity-type=openid_provider",
            REGISTRY + ".static-peers[0].metadata[0].json={\"issuer\": \"" + OP + "\"}")
        .withBean("opsCustomizer", PeerRegistryCustomizer.class, () -> customizer("ops", validator, null))
        .withBean("unknownCustomizer", PeerRegistryCustomizer.class, () -> customizer("unknown", null, null))
        .run(context -> {
          assertThat(context).hasNotFailed();
          final PeerRecord peer =
              Objects.requireNonNull(context.getBean(PeerRegistry.class).get(new EntityID(OP)));
          assertThat(peer.getData(Scopes.class)).isEqualTo(new Scopes("openid"));
        });
    this.runner
        .withBean("first", PeerRegistryCustomizer.class, () -> customizer("ops", null, null))
        .withBean("second", PeerRegistryCustomizer.class, () -> customizer("ops", null, null))
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("There are two PeerRegistryCustomizer beans for the registry 'ops'"));
  }

  @Test
  void stores() {
    this.runner.withPropertyValues(REGISTRY + ".store=other")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
            REGISTRY + ".store is other, but no PeerRegistryCustomizer for 'ops' gives a store"));
    final PeerStore store = new InMemoryPeerStore(null);
    this.runner.withPropertyValues(REGISTRY + ".store=other")
        .withBean(PeerRegistryCustomizer.class, () -> customizer("ops", null, store))
        .run(context -> assertThat(context).hasNotFailed());
    this.runner.withPropertyValues(REGISTRY + ".store=redis")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining(REGISTRY + ".store is redis, but there is no single StringRedisTemplate bean"));
    this.runner.withPropertyValues(REGISTRY + ".store=redis", REGISTRY + ".cache-file=peers.json")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining(REGISTRY + ".cache-file can only be given with store memory"));
  }

  @Test
  void crossChecks() {
    this.runner.withPropertyValues(REGISTRY + ".trust-context=other")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
            REGISTRY + ".trust-context is 'other', which is not in oidf.trust.contexts"));
    this.runner.withPropertyValues(REGISTRY + ".resolver=https://resolver.example.com")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
            REGISTRY + ".resolver is https://resolver.example.com, which is not in oidf.resolver.resolvers"));
  }

  @Test
  void severalRegistries() {
    final String rps = "oidf.peers.registries.rps";
    this.runner.withPropertyValues(rps + ".entity-type=openid_relying_party", rps + ".trust-context=sc",
            rps + ".primary=true")
        .run(context -> {
          assertThat(context.getBeansOfType(PeerRegistry.class)).hasSize(2);
          assertThat(context.getBean(PeerRegistry.class))
              .isSameAs(context.getBean("oidf.peers.rps", PeerRegistry.class));
          assertThat(context.getBean(FederationContextManager.class).getPeerRegistries()).containsOnlyKeys("ops",
              "rps");
        });
    this.runner.withPropertyValues(rps + ".entity-type=openid_relying_party", rps + ".trust-context=sc")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.peers.registries: several peer registries and none is primary"));
  }

  private static PeerRegistryCustomizer customizer(final String name, final @Nullable PeerValidator validator,
      final @Nullable PeerStore store) {
    return new PeerRegistryCustomizer() {
      @Override
      public @NonNull String getRegistryName() {
        return name;
      }

      @Override
      public @Nullable PeerValidator getValidator() {
        return validator;
      }

      @Override
      public @Nullable PeerStore getStore() {
        return store;
      }
    };
  }

  private static String jwks() {
    try {
      return new JWKSet(new ECKeyGenerator(Curve.P_256).keyID("ta-1").generate().toPublicJWK()).toString();
    }
    catch (final JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * The application's data in the tests.
   *
   * @param scope a scope
   */
  private record Scopes(String scope) implements PeerData {
  }

}
