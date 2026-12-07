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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.beans.factory.SmartInitializingSingleton;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustedEntities;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.resolution.ResolverTrustManager;

import java.util.Objects;

/**
 * Checks the trust contexts of the configured resolvers when the beans have been created, and, with
 * {@code oidf.resolver.load-keys-at-startup}, obtains the keys of each resolver in each of its contexts.
 *
 * @author Martin Lindström
 */
public class ResolverKeyLoader implements SmartInitializingSingleton {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(ResolverKeyLoader.class);

  /** The resolver properties. */
  private final OidfResolverProperties properties;

  /** The trust manager of the resolvers. */
  private final ResolverTrustManager trustManager;

  /** The bean factory, for the trust contexts. */
  private final BeanFactory beanFactory;

  /**
   * Constructor.
   *
   * @param properties the resolver properties
   * @param trustManager the trust manager of the resolvers
   * @param beanFactory the bean factory, for the trust contexts
   */
  public ResolverKeyLoader(final @NonNull OidfResolverProperties properties,
      final @NonNull ResolverTrustManager trustManager, final @NonNull BeanFactory beanFactory) {
    this.properties = Objects.requireNonNull(properties, "properties must not be null");
    this.trustManager = Objects.requireNonNull(trustManager, "trustManager must not be null");
    this.beanFactory = Objects.requireNonNull(beanFactory, "beanFactory must not be null");
  }

  /**
   * Checks the trust contexts of the resolvers, and obtains their keys if they are to be loaded at startup.
   *
   * @throws IllegalStateException if a trust context does not exist, or keys cannot be obtained and startup is to
   *     fail then
   */
  @Override
  public void afterSingletonsInstantiated() {
    for (int i = 0; i < this.properties.getResolvers().size(); i++) {
      final OidfResolverProperties.Resolver resolver = this.properties.getResolvers().get(i);
      final String property = "%s.resolvers[%d]".formatted(OidfResolverProperties.PREFIX, i);
      final EntityID entityId = TrustedEntities.entityId(resolver.getEntityId(), property + ".entity-id");
      for (int j = 0; j < resolver.getTrustContexts().size(); j++) {
        final String name = resolver.getTrustContexts().get(j);
        final EntityTrust entityTrust = this.trustContext(name, "%s.trust-contexts[%d]".formatted(property, j));
        if (this.properties.isLoadKeysAtStartup()) {
          this.load(entityId, entityTrust);
        }
      }
    }
  }

  /**
   * Obtains the keys of a resolver in a trust context.
   *
   * @param resolver the resolver
   * @param entityTrust the trust context
   * @throws IllegalStateException if the keys cannot be obtained and startup is to fail then
   */
  private void load(final @NonNull EntityID resolver, final @NonNull EntityTrust entityTrust) {
    try {
      this.trustManager.loadKeys(resolver, entityTrust);
      log.debug("Obtained the keys of the resolver {} in '{}' at startup", resolver, entityTrust.getName());
    }
    catch (final FederationValidationException e) {
      if (this.properties.isFailOnStartupError()) {
        throw new IllegalStateException("The keys of the resolver %s in '%s' could not be obtained: %s"
            .formatted(resolver, entityTrust.getName(), e.getMessage()), e);
      }
      log.warn("The keys of the resolver {} in '{}' could not be obtained at startup, they are obtained again at its "
          + "first response: {}", resolver, entityTrust.getName(), e.getMessage());
    }
  }

  /**
   * Gets a trust context by name.
   *
   * @param name the name
   * @param property the property that names it, for the message
   * @return the trust context
   * @throws IllegalStateException if there is no trust context with the name
   */
  private @NonNull EntityTrust trustContext(final @NonNull String name, final @NonNull String property) {
    try {
      return this.beanFactory.getBean(OidfTrustAutoConfiguration.CONTEXT_BEAN_PREFIX + name, EntityTrust.class);
    }
    catch (final NoSuchBeanDefinitionException e) {
      throw new IllegalStateException("%s: no trust context named '%s'".formatted(property, name), e);
    }
  }

}
