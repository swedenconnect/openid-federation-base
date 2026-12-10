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

import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.NonNull;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.metrics.FederationClientMetrics;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.trust.metrics.TrustMetrics;

/**
 * Auto-configuration of the Micrometer metrics of the libraries. When Micrometer is on the class path and the
 * application has a {@link MeterRegistry}, a {@link FederationClientMetrics} and a {@link TrustMetrics} are registered
 * with the event listeners. It is on unless {@code oidf.metrics.enabled} is false.
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = OidfCoreAutoConfiguration.class,
    afterName = "org.springframework.boot.micrometer.metrics.autoconfigure.CompositeMeterRegistryAutoConfiguration")
@EnableConfigurationProperties(OidfConfigurationProperties.class)
@ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
@ConditionalOnBean(MeterRegistry.class)
@ConditionalOnBooleanProperty(name = MetricsProperties.PROPERTY + ".enabled", matchIfMissing = true)
public class OidfMetricsAutoConfiguration {

  /**
   * Creates the metrics of the federation client and the cache stores, and registers them with the listeners.
   *
   * @param registry the meter registry
   * @param listeners the listeners
   * @param properties the properties
   * @return the metrics listener
   */
  @Bean
  @ConditionalOnMissingBean
  @NonNull FederationClientMetrics oidfFederationClientMetrics(final MeterRegistry registry,
      final FederationListeners listeners, final OidfConfigurationProperties properties) {
    final FederationClientMetrics metrics =
        new FederationClientMetrics(registry, properties.getMetrics().toEntityTagPolicy());
    listeners.register(metrics);
    return metrics;
  }

  /**
   * Creates the metrics of trust chains, trust marks and federation resolvers, and registers them with the listeners.
   *
   * @param registry the meter registry
   * @param listeners the listeners
   * @return the metrics listener
   */
  @Bean
  @ConditionalOnMissingBean
  @NonNull TrustMetrics oidfTrustMetrics(final MeterRegistry registry, final FederationListeners listeners) {
    final TrustMetrics metrics = new TrustMetrics(registry);
    listeners.register(metrics);
    return metrics;
  }

}
