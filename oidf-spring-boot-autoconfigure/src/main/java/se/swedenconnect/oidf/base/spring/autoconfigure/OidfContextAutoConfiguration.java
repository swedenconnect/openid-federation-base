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
package se.swedenconnect.oidf.base.spring.autoconfigure;

import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.OidfEntityAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.OidfPeerAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.peer.PeerRegistry;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Auto-configuration of the {@link FederationContextManager}, which finds the trust contexts, the application's own
 * entities and the peer registries by name.
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = { OidfTrustAutoConfiguration.class, OidfEntityAutoConfiguration.class,
    OidfPeerAutoConfiguration.class })
public class OidfContextAutoConfiguration {

  /**
   * Creates the context manager from the beans of the trust contexts and the entities.
   *
   * @param properties the properties directly under {@code oidf.}
   * @param beanFactory the bean factory
   * @return the context manager
   */
  @Bean
  @ConditionalOnMissingBean
  FederationContextManager oidfFederationContextManager(final OidfConfigurationProperties properties,
      final ListableBeanFactory beanFactory) {
    final Map<String, EntityTrust> trustContexts = new LinkedHashMap<>();
    properties.getTrust().getContexts().keySet().forEach(name -> trustContexts.put(name,
        beanFactory.getBean(OidfTrustAutoConfiguration.CONTEXT_BEAN_PREFIX + name, EntityTrust.class)));
    final Map<String, FederationEntity> entities = new LinkedHashMap<>();
    properties.entitiesByName().keySet().forEach(name -> entities.put(name,
        beanFactory.getBean(OidfEntityAutoConfiguration.ENTITY_BEAN_PREFIX + name, FederationEntity.class)));
    final Map<String, PeerRegistry> peerRegistries = new LinkedHashMap<>();
    properties.getPeers().getRegistries().keySet().forEach(name -> peerRegistries.put(name,
        beanFactory.getBean(OidfPeerAutoConfiguration.REGISTRY_BEAN_PREFIX + name, PeerRegistry.class)));
    return new FederationContextManager(trustContexts, entities, peerRegistries);
  }

}
