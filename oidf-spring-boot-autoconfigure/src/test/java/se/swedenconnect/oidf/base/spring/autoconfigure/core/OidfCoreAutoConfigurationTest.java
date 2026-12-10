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
package se.swedenconnect.oidf.base.spring.autoconfigure.core;

import io.micrometer.core.instrument.observation.DefaultMeterObservationHandler;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.micrometer.observation.ObservationRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.cache.CacheManager;
import org.springframework.cache.concurrent.ConcurrentMapCacheManager;
import org.springframework.http.client.observation.DefaultClientRequestObservationConvention;
import org.springframework.web.client.RestClient;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.cache.CacheStore;
import se.swedenconnect.oidf.base.cache.InMemoryCacheStore;
import se.swedenconnect.oidf.base.client.CacheMode;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.cache.SpringCacheStore;
import se.swedenconnect.oidf.base.spring.client.FederationClientRequestObservationConvention;
import se.swedenconnect.oidf.base.spring.client.RestClientFederationClient;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link OidfCoreAutoConfiguration}.
 *
 * @author Martin Lindström
 */
class OidfCoreAutoConfigurationTest {

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withConfiguration(AutoConfigurations.of(OidfCoreAutoConfiguration.class));

  @Test
  void defaults() {
    this.runner.run(context -> {
      assertThat(context).hasSingleBean(ClockSettings.class)
          .hasSingleBean(FederationListeners.class)
          .hasSingleBean(RestClientFederationClient.class)
          .hasSingleBean(JwksResolver.class);
      assertThat(context.getBean(ClockSettings.class).clockSkew()).isEqualTo(ClockSettings.DEFAULT_CLOCK_SKEW);
      assertThat(context.getBean(CacheStore.class)).isInstanceOf(InMemoryCacheStore.class);
      assertThat(context.getBean(FederationClient.class).withCacheMode(CacheMode.USE_CACHE)).isNotNull();
    });
  }

  @Test
  void clientIsBuiltFromTheApplicationsRestClientBuilder() {
    final AtomicReference<Map<String, Object>> attributes = new AtomicReference<>();
    this.runner.withBean(RestClient.Builder.class, () -> RestClient.builder()
            .requestInterceptor((request, body, execution) -> {
              attributes.set(Map.copyOf(request.getAttributes()));
              throw new IOException("Stopped by the test");
            }))
        .run(context -> {
          final RestClientFederationClient client = context.getBean(RestClientFederationClient.class);
          assertThatThrownBy(() -> client.metadata(URI.create("https://op.example.com/metadata"), CacheMode.NO_CACHE))
              .isInstanceOf(FederationFetchException.class);
          assertThat(attributes.get())
              .containsEntry(FederationClientRequestObservationConvention.ENDPOINT_ATTRIBUTE,
                  FederationEndpoint.METADATA_URI);
        });
  }

  @Test
  void observationNameFollowsSpringBoot() {
    final SimpleMeterRegistry meters = new SimpleMeterRegistry();
    this.runner.withBean(RestClient.Builder.class, () -> this.observedBuilder(meters))
        .withPropertyValues("management.observations.http.client.requests.name=outgoing")
        .run(context -> {
          this.callMetadata(context.getBean(RestClientFederationClient.class));
          assertThat(meters.get("outgoing")
              .tag("client.name", FederationClientRequestObservationConvention.CLIENT_NAME)
              .timer().count()).isEqualTo(1);
        });
  }

  @Test
  void customizersAdjustTheBuilder() {
    final SimpleMeterRegistry meters = new SimpleMeterRegistry();
    final List<String> order = new ArrayList<>();
    this.runner.withBean(RestClient.Builder.class, () -> this.observedBuilder(meters))
        .withBean("first", FederationClientCustomizer.class, () -> builder -> order.add("first"))
        .withBean("host", FederationClientCustomizer.class, () -> builder -> {
          order.add("host");
          builder.observationConvention(new DefaultClientRequestObservationConvention());
        })
        .run(context -> {
          this.callMetadata(context.getBean(RestClientFederationClient.class));
          assertThat(order).containsExactlyInAnyOrder("first", "host");
          assertThat(meters.get("http.client.requests").tag("client.name", "op.example.com").timer().count())
              .isEqualTo(1);
        });
  }

  private RestClient.Builder observedBuilder(final SimpleMeterRegistry meters) {
    final ObservationRegistry observations = ObservationRegistry.create();
    observations.observationConfig().observationHandler(DefaultMeterObservationHandler.builder(meters).build());
    return RestClient.builder()
        .observationRegistry(observations)
        .requestInterceptor((request, body, execution) -> {
          throw new IOException("Stopped by the test");
        });
  }

  private void callMetadata(final RestClientFederationClient client) {
    assertThatThrownBy(() -> client.metadata(URI.create("https://op.example.com/metadata"), CacheMode.NO_CACHE))
        .isInstanceOf(FederationFetchException.class);
  }

  @Test
  void settings() {
    this.runner.withPropertyValues("oidf.clock.allowed-skew=30s", "oidf.client.connect-timeout=2s",
            "oidf.client.cache.mode=refresh", "oidf.client.cache.modes.trust-mark-status=no-cache",
            "oidf.client.cache.modes.entity-configuration=refresh-with-fallback",
            "oidf.client.cache.default-time-to-live=5m", "oidf.client.cache.refresh-factor=0.75")
        .run(context -> {
          assertThat(context).hasNotFailed();
          assertThat(context.getBean(ClockSettings.class).clockSkew()).isEqualTo(Duration.ofSeconds(30));
          final ClientProperties.Cache cache =
              context.getBean(OidfConfigurationProperties.class).getClient().getCache();
          assertThat(cache.getMode()).isEqualTo(CacheMode.REFRESH);
          assertThat(cache.getModes()).containsEntry(FederationEndpoint.TRUST_MARK_STATUS, CacheMode.NO_CACHE)
              .containsEntry(FederationEndpoint.ENTITY_CONFIGURATION, CacheMode.REFRESH_WITH_FALLBACK);
        });
  }

  @Test
  void invalidSettings() {
    this.runner.withPropertyValues("oidf.client.cache.refresh-factor=2")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining("oidf.client: refreshFactor"));
    this.runner.withPropertyValues("oidf.clock.allowed-skew=-1s")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining("oidf.clock.allowed-skew"));
    this.runner.withPropertyValues("oidf.client.cache.max-entries=0")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining("oidf.client.cache.max-entries"));
    this.runner.withPropertyValues("oidf.client.cache.spring-cache-name= ")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.client.cache.spring-cache-name"));
  }

  @Test
  void noCache() {
    this.runner.withPropertyValues("oidf.client.cache.store=none").run(context -> {
      assertThat(context).hasSingleBean(FederationClient.class).doesNotHaveBean(CacheStore.class);
      assertThatThrownBy(() -> context.getBean(FederationClient.class).withCacheMode(CacheMode.USE_CACHE))
          .isInstanceOf(IllegalStateException.class);
    });
  }

  @Test
  void springCache() {
    this.runner.withPropertyValues("oidf.client.cache.store=spring-cache")
        .withBean(CacheManager.class, () -> new ConcurrentMapCacheManager("oidf"))
        .run(context -> assertThat(context.getBean(CacheStore.class)).isInstanceOf(SpringCacheStore.class));
    this.runner.withPropertyValues("oidf.client.cache.store=spring-cache")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.client.cache.store is spring-cache"));
    this.runner.withPropertyValues("oidf.client.cache.store=spring-cache",
            "oidf.client.cache.spring-cache-name=other")
        .withBean(CacheManager.class, () -> new ConcurrentMapCacheManager("oidf"))
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining("'other'"));
  }

  @Test
  void storeTypeSpelling() {
    this.runner.withPropertyValues("oidf.client.cache.store=SPRING_CACHE")
        .withBean(CacheManager.class, () -> new ConcurrentMapCacheManager("oidf"))
        .run(context -> assertThat(context.getBean(CacheStore.class)).isInstanceOf(SpringCacheStore.class));
  }

  @Test
  void redisWithoutTemplate() {
    this.runner.withPropertyValues("oidf.client.cache.store=redis")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.client.cache.store is redis"));
  }

  @Test
  void otherStore() {
    final CacheStore own = new InMemoryCacheStore();
    this.runner.withPropertyValues("oidf.client.cache.store=other")
        .withBean(CacheStore.class, () -> own)
        .run(context -> assertThat(context.getBean(CacheStore.class)).isSameAs(own));
    this.runner.withPropertyValues("oidf.client.cache.store=other")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.client.cache.store is other"));
  }

  @Test
  void sslBundleWithoutBundles() {
    this.runner.withPropertyValues("oidf.client.ssl-bundle=federation")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining("ssl-bundle"));
  }

  @Test
  void applicationClient() {
    final RestClientFederationClient own = RestClientFederationClient.builder().build();
    this.runner.withBean(FederationClient.class, () -> own)
        .run(context -> assertThat(context.getBean(FederationClient.class)).isSameAs(own));
  }

}
