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

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.util.ClassUtils;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.monitor.FederationServiceMonitor;
import se.swedenconnect.oidf.base.monitor.FederationServiceStateStore;
import se.swedenconnect.oidf.base.monitor.InMemoryFederationServiceStateStore;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;

/**
 * Auto-configuration of the {@link FederationServiceMonitor}, which records the outcome of each call to a federation
 * service for the health indicator. It is registered with the event listeners, and is on unless
 * {@code oidf.monitor.enabled} is false.
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = OidfCoreAutoConfiguration.class)
@EnableConfigurationProperties(OidfConfigurationProperties.class)
@ConditionalOnBooleanProperty(name = MonitorProperties.PROPERTY + ".enabled", matchIfMissing = true)
public class OidfMonitorAutoConfiguration {

  /**
   * Creates the monitor with the store of {@code oidf.monitor.store}, and registers it with the listeners.
   *
   * @param properties the properties
   * @param listeners the listeners
   * @param ownStore the application's own store, for the store other
   * @param beanFactory the bean factory
   * @return the monitor
   * @throws IllegalStateException if the store cannot be created
   */
  @Bean
  @ConditionalOnMissingBean
  FederationServiceMonitor oidfFederationServiceMonitor(final OidfConfigurationProperties properties,
      final FederationListeners listeners, final ObjectProvider<FederationServiceStateStore> ownStore,
      final ListableBeanFactory beanFactory) throws IllegalStateException {
    final MonitorProperties monitor = properties.getMonitor();
    final FederationServiceStateStore store = switch (monitor.getStore()) {
      case MEMORY -> new InMemoryFederationServiceStateStore();
      case REDIS -> {
        if (!ClassUtils.isPresent("org.springframework.data.redis.core.StringRedisTemplate",
            OidfMonitorAutoConfiguration.class.getClassLoader())) {
          throw new IllegalStateException("%s.store is redis, but Spring Data Redis is not on the class path"
              .formatted(MonitorProperties.PROPERTY));
        }
        yield RedisStateStores.create(beanFactory, monitor);
      }
      case OTHER -> {
        final FederationServiceStateStore own = ownStore.getIfUnique();
        if (own == null) {
          throw new IllegalStateException("%s.store is other, but there is no single FederationServiceStateStore bean"
              .formatted(MonitorProperties.PROPERTY));
        }
        yield own;
      }
    };
    final FederationServiceMonitor serviceMonitor = new FederationServiceMonitor(store);
    listeners.register(serviceMonitor);
    return serviceMonitor;
  }

}
