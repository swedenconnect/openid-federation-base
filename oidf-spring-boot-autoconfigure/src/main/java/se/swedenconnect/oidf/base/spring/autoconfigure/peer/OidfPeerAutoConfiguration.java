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

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.OidfResolverAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;

/**
 * Auto-configuration of the peer registries in {@code oidf.peers.registries}: for each, a {@code PeerRegistry} bean
 * with the background jobs of its federation peers. See {@link PeerRegistryRegistrar} for the beans, and
 * {@link PeerRegistryCustomizer} for what the application gives a registry.
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = { OidfTrustAutoConfiguration.class, OidfResolverAutoConfiguration.class })
@EnableConfigurationProperties(OidfConfigurationProperties.class)
public class OidfPeerAutoConfiguration {

  /** The prefix of the names of the beans of the peer registries, followed by the name of the registry. */
  public static final String REGISTRY_BEAN_PREFIX = "oidf.peers.";

  /**
   * Registers the beans of the peer registries.
   *
   * @param environment the environment
   * @return the registrar
   */
  @Bean
  static PeerRegistryRegistrar oidfPeerRegistryRegistrar(final Environment environment) {
    return new PeerRegistryRegistrar(environment);
  }

  /**
   * Collects the application's customizers of the peer registries.
   *
   * @param customizers the customizers
   * @param properties the properties
   * @return the customizers by registry name
   * @throws IllegalStateException if two customizers are for the same registry
   */
  @Bean
  PeerRegistryCustomizers oidfPeerRegistryCustomizers(final ObjectProvider<PeerRegistryCustomizer> customizers,
      final OidfConfigurationProperties properties) throws IllegalStateException {
    return new PeerRegistryCustomizers(customizers.orderedStream().toList(),
        properties.getPeers().getRegistries().keySet());
  }

}
