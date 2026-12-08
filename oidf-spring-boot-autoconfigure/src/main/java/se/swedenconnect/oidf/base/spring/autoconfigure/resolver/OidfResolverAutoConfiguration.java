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
package se.swedenconnect.oidf.base.spring.autoconfigure.resolver;

import org.springframework.beans.factory.BeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustedEntities;
import se.swedenconnect.oidf.base.trust.TrustedEntity;
import se.swedenconnect.oidf.base.trust.resolution.FederationResolverClient;
import se.swedenconnect.oidf.base.trust.resolution.ResolverTrustManager;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.util.ArrayList;
import java.util.List;

/**
 * Auto-configuration of the client for the federation resolvers in {@code oidf.resolver.resolvers}: the trust manager
 * of the resolvers' keys, the resolver client, and the loading of the keys at startup.
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = OidfTrustAutoConfiguration.class)
@EnableConfigurationProperties(OidfConfigurationProperties.class)
@Conditional(OnResolversCondition.class)
public class OidfResolverAutoConfiguration {

  /**
   * Creates the trust manager of the resolvers' keys, with the resolvers whose keys are configured.
   *
   * @param properties the properties
   * @param client the federation client
   * @param validator the trust chain validator
   * @param listeners the listeners
   * @param clockSettings the clock settings
   * @return the trust manager
   * @throws IllegalStateException if the settings cannot be used
   */
  @Bean
  @ConditionalOnMissingBean
  ResolverTrustManager oidfResolverTrustManager(final OidfConfigurationProperties properties,
      final FederationClient client, final TrustChainValidator validator, final FederationListeners listeners,
      final ClockSettings clockSettings) {
    final List<TrustedEntity> configured = new ArrayList<>();
    for (int i = 0; i < properties.getResolver().getResolvers().size(); i++) {
      final ResolverProperties.Resolver resolver = properties.getResolver().getResolvers().get(i);
      final String property = "%s.resolvers[%d]".formatted(ResolverProperties.PROPERTY, i);
      if (resolver.hasKeys()) {
        configured.add(TrustedEntities.create(resolver, property));
      }
    }
    try {
      return new ResolverTrustManager(client, configured, validator, listeners, clockSettings);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("%s.resolvers: %s".formatted(ResolverProperties.PROPERTY, e.getMessage()), e);
    }
  }

  /**
   * Creates the client for the federation resolvers.
   *
   * @param client the federation client
   * @param trustManager the trust manager of the resolvers' keys
   * @return the resolver client
   */
  @Bean
  @ConditionalOnMissingBean
  FederationResolverClient oidfFederationResolverClient(final FederationClient client,
      final ResolverTrustManager trustManager) {
    return new FederationResolverClient(client, trustManager);
  }

  /**
   * Creates the loader that checks the resolvers' trust contexts and obtains their keys at startup.
   *
   * @param properties the properties
   * @param trustManager the trust manager of the resolvers' keys
   * @param beanFactory the bean factory
   * @return the loader
   */
  @Bean
  @ConditionalOnMissingBean
  ResolverKeyLoader oidfResolverKeyLoader(final OidfConfigurationProperties properties,
      final ResolverTrustManager trustManager, final BeanFactory beanFactory) {
    return new ResolverKeyLoader(properties.getResolver(), trustManager, beanFactory);
  }

}
