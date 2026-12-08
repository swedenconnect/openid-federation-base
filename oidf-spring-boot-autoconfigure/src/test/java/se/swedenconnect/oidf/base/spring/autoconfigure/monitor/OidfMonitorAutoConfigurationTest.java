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
package se.swedenconnect.oidf.base.spring.autoconfigure.monitor;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.monitor.FederationServiceMonitor;
import se.swedenconnect.oidf.base.monitor.FederationServiceStateStore;
import se.swedenconnect.oidf.base.monitor.InMemoryFederationServiceStateStore;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link OidfMonitorAutoConfiguration}.
 *
 * @author Martin Lindström
 */
class OidfMonitorAutoConfigurationTest {

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withConfiguration(AutoConfigurations.of(OidfCoreAutoConfiguration.class, OidfMonitorAutoConfiguration.class));

  @Test
  void defaults() {
    this.runner.run(context -> {
      assertThat(context).hasSingleBean(FederationServiceMonitor.class);
      final FederationListeners listeners = context.getBean(FederationListeners.class);
      assertThat(listeners.remove(context.getBean(FederationServiceMonitor.class))).isTrue();
      assertThat(listeners.hasListeners(FederationClientListener.class)).isTrue();
    });
  }

  @Test
  void disabled() {
    this.runner.withPropertyValues("oidf.monitor.enabled=false")
        .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(FederationServiceMonitor.class));
  }

  @Test
  void stores() {
    final FederationServiceStateStore own = new InMemoryFederationServiceStateStore();
    this.runner.withPropertyValues("oidf.monitor.store=other")
        .withBean(FederationServiceStateStore.class, () -> own)
        .run(context -> assertThat(context).hasNotFailed().hasSingleBean(FederationServiceMonitor.class));
    this.runner.withPropertyValues("oidf.monitor.store=other")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
            "oidf.monitor.store is other, but there is no single FederationServiceStateStore bean"));
    this.runner.withPropertyValues("oidf.monitor.store=redis")
        .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
            "oidf.monitor.store is redis, but there is no single StringRedisTemplate bean"));
  }

}
