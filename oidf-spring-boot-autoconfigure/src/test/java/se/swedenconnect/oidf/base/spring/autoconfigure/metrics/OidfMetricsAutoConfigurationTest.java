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
package se.swedenconnect.oidf.base.spring.autoconfigure.metrics;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.metrics.FederationClientMetrics;
import se.swedenconnect.oidf.base.metrics.EntityTagPolicy;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.trust.event.TrustChainListener;
import se.swedenconnect.oidf.base.trust.metrics.TrustMetrics;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link OidfMetricsAutoConfiguration} and {@link MetricsProperties}.
 *
 * @author Martin Lindström
 */
class OidfMetricsAutoConfigurationTest {

  private static final EntityID OP = new EntityID("https://op.example.com");

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withConfiguration(AutoConfigurations.of(OidfCoreAutoConfiguration.class, OidfMetricsAutoConfiguration.class));

  @Test
  void registeredWhenThereIsAMeterRegistry() {
    this.runner.withBean(MeterRegistry.class, SimpleMeterRegistry::new)
        .run(context -> {
          assertThat(context).hasSingleBean(FederationClientMetrics.class).hasSingleBean(TrustMetrics.class);
          final FederationListeners listeners = context.getBean(FederationListeners.class);
          assertThat(listeners.hasListeners(TrustChainListener.class)).isTrue();
          assertThat(context.getBean(OidfConfigurationProperties.class).getMetrics().getEntityTag())
              .isEqualTo(EntityTagPolicy.Mode.FEDERATION_SERVICES);
        });
  }

  @Test
  void notRegisteredWithoutAMeterRegistry() {
    this.runner.run(context -> assertThat(context).hasNotFailed()
        .doesNotHaveBean(FederationClientMetrics.class)
        .doesNotHaveBean(TrustMetrics.class));
  }

  @Test
  void disabled() {
    this.runner.withBean(MeterRegistry.class, SimpleMeterRegistry::new)
        .withPropertyValues("oidf.metrics.enabled=false")
        .run(context -> assertThat(context).hasNotFailed()
            .doesNotHaveBean(FederationClientMetrics.class)
            .doesNotHaveBean(TrustMetrics.class));
  }

  @Test
  void entityTagSettings() {
    this.runner.withBean(MeterRegistry.class, SimpleMeterRegistry::new)
        .withPropertyValues("oidf.metrics.entity-tag=none", "oidf.metrics.entities[0]=" + OP.getValue())
        .run(context -> {
          final FederationListeners listeners = context.getBean(FederationListeners.class);
          listeners.publish(FederationClientListener.class, () -> new FederationServiceCallEvent(Instant.now(),
                  FederationEndpoint.ENTITY_CONFIGURATION, URI.create("https://op.example.com/x"), OP,
                  FederationServiceCallEvent.Outcome.SUCCESS, null, Duration.ofMillis(10)),
              FederationClientListener::onServiceCall);
          final MeterRegistry registry = context.getBean(MeterRegistry.class);
          assertThat(registry.get(FederationClientMetrics.CALLS).tag("entity", OP.getValue()).timer().count())
              .isEqualTo(1);
        });
  }

  @Test
  void invalidEntity() {
    //noinspection HttpUrlsUsage
    this.runner.withPropertyValues("oidf.metrics.entities[0]=http://op.example.com")
        .run(context -> assertThat(context).getFailure()
            .hasStackTraceContaining("oidf.metrics.entities[0] is not a valid entity identifier"));
  }

}
