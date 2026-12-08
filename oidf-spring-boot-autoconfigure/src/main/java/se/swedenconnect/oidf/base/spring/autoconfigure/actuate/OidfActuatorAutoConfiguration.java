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

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.actuate.autoconfigure.endpoint.condition.ConditionalOnAvailableEndpoint;
import org.springframework.boot.actuate.autoconfigure.info.ConditionalOnEnabledInfoContributor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.health.autoconfigure.contributor.ConditionalOnEnabledHealthIndicator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.monitor.FederationServiceMonitor;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationContextManager;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfContextAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.OnPublishingCondition;
import se.swedenconnect.oidf.base.spring.autoconfigure.monitor.OidfMonitorAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.ConfiguredPeerRegistry;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.OidfPeerAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.OnPeerRegistriesCondition;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.OidfResolverAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.ResolverKeyLoader;
import se.swedenconnect.oidf.base.trust.resolution.ResolverTrustManager;

import java.util.List;

/**
 * Auto-configuration of the actuator support, when Spring Boot Actuator is on the class path: the
 * {@value OidfPeersEndpoint#ID} and {@value OidfEntityConfigurationEndpoint#ID} endpoints, the {@code oidf} info
 * contributor, and the health indicators {@value #SERVICES_HEALTH}, {@value #ENTITY_CONFIGURATION_HEALTH},
 * {@value #RESOLVERS_HEALTH} and {@value #PEERS_HEALTH}. Each health indicator can be turned off with
 * {@code management.health.<id>.enabled}.
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = { OidfContextAutoConfiguration.class, OidfMonitorAutoConfiguration.class,
    OidfResolverAutoConfiguration.class, OidfPeerAutoConfiguration.class })
@ConditionalOnClass(name = OidfActuatorAutoConfiguration.ACTUATOR_CLASS)
public class OidfActuatorAutoConfiguration {

  /** A class of Spring Boot Actuator. */
  static final String ACTUATOR_CLASS =
      "org.springframework.boot.actuate.autoconfigure.endpoint.EndpointAutoConfiguration";

  /** A class of Spring Boot's health support. */
  static final String HEALTH_CLASS = "org.springframework.boot.health.contributor.HealthIndicator";

  /** The identifier of the health indicator of the federation services. */
  public static final String SERVICES_HEALTH = "oidf-federation-services";

  /** The identifier of the health indicator of the Entity Configurations. */
  public static final String ENTITY_CONFIGURATION_HEALTH = "oidf-entity-configuration";

  /** The identifier of the health indicator of the federation resolvers. */
  public static final String RESOLVERS_HEALTH = "oidf-resolvers";

  /** The identifier of the health indicator of the peer registries. */
  public static final String PEERS_HEALTH = "oidf-peers";

  /**
   * Creates the {@value OidfPeersEndpoint#ID} endpoint.
   *
   * @param manager the context manager
   * @return the endpoint
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnAvailableEndpoint
  @Conditional(OnPeerRegistriesCondition.class)
  OidfPeersEndpoint oidfPeersActuatorEndpoint(final FederationContextManager manager) {
    return new OidfPeersEndpoint(manager);
  }

  /**
   * Creates the {@value OidfEntityConfigurationEndpoint#ID} endpoint.
   *
   * @param manager the context manager
   * @return the endpoint
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnAvailableEndpoint
  @Conditional(OnPublishingCondition.class)
  OidfEntityConfigurationEndpoint oidfEntityConfigurationActuatorEndpoint(final FederationContextManager manager) {
    return new OidfEntityConfigurationEndpoint(manager);
  }

  /**
   * Creates the {@code oidf} info contributor.
   *
   * @param manager the context manager
   * @param properties the properties
   * @return the info contributor
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnEnabledInfoContributor(OidfInfoContributor.KEY)
  OidfInfoContributor oidfInfoContributor(final FederationContextManager manager,
      final OidfConfigurationProperties properties) {
    return new OidfInfoContributor(manager, properties.getResolver());
  }

  /**
   * The health indicators, when Spring Boot's health support is on the class path.
   */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnClass(name = HEALTH_CLASS)
  static class HealthConfiguration {

    /**
     * Creates the health indicator of the federation services.
     *
     * @param monitor the monitor of the services
     * @return the health indicator
     */
    @Bean(SERVICES_HEALTH)
    @ConditionalOnBean(FederationServiceMonitor.class)
    @ConditionalOnMissingBean(name = SERVICES_HEALTH)
    @ConditionalOnEnabledHealthIndicator(SERVICES_HEALTH)
    FederationServicesHealthIndicator oidfFederationServicesHealthIndicator(final FederationServiceMonitor monitor) {
      return new FederationServicesHealthIndicator(monitor);
    }

    /**
     * Creates the health indicator of the Entity Configurations.
     *
     * @param manager the context manager
     * @param clockSettings the clock settings
     * @return the health indicator
     */
    @Bean(ENTITY_CONFIGURATION_HEALTH)
    @Conditional(OnPublishingCondition.class)
    @ConditionalOnMissingBean(name = ENTITY_CONFIGURATION_HEALTH)
    @ConditionalOnEnabledHealthIndicator(ENTITY_CONFIGURATION_HEALTH)
    EntityConfigurationHealthIndicator oidfEntityConfigurationHealthIndicator(final FederationContextManager manager,
        final ClockSettings clockSettings) {
      return new EntityConfigurationHealthIndicator(List.copyOf(manager.getEntities().values()), clockSettings);
    }

    /**
     * Creates the health indicator of the federation resolvers.
     *
     * @param properties the properties
     * @param trustManager the trust manager of the resolvers' keys
     * @param keyLoader the loader of the resolvers' keys at startup
     * @return the health indicator
     */
    @Bean(RESOLVERS_HEALTH)
    @ConditionalOnBean({ ResolverTrustManager.class, ResolverKeyLoader.class })
    @ConditionalOnMissingBean(name = RESOLVERS_HEALTH)
    @ConditionalOnEnabledHealthIndicator(RESOLVERS_HEALTH)
    ResolversHealthIndicator oidfResolversHealthIndicator(final OidfConfigurationProperties properties,
        final ResolverTrustManager trustManager, final ResolverKeyLoader keyLoader) {
      return new ResolversHealthIndicator(properties.getResolver(), trustManager, keyLoader);
    }

    /**
     * Creates the health indicator of the peer registries.
     *
     * @param properties the properties
     * @param beanFactory the bean factory, for the registries
     * @return the health indicator
     */
    @Bean(PEERS_HEALTH)
    @Conditional(OnPeerRegistriesCondition.class)
    @ConditionalOnMissingBean(name = PEERS_HEALTH)
    @ConditionalOnEnabledHealthIndicator(PEERS_HEALTH)
    PeersHealthIndicator oidfPeersHealthIndicator(final OidfConfigurationProperties properties,
        final ListableBeanFactory beanFactory) {
      return new PeersHealthIndicator(properties.getPeers().getRegistries().keySet().stream()
          .map(name -> beanFactory.getBean(OidfPeerAutoConfiguration.REGISTRY_BEAN_PREFIX + name + ".configured",
              ConfiguredPeerRegistry.class))
          .toList());
    }
  }

}
