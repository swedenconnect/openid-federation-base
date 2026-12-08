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
import org.springframework.beans.factory.SmartInitializingSingleton;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustedEntities;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.resolution.ResolverTrustManager;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Obtains the keys of each configured resolver in each of its trust contexts when the beans have been created, if
 * {@code oidf.resolver.load-keys-at-startup} is true.
 *
 * @author Martin Lindström
 */
public class ResolverKeyLoader implements SmartInitializingSingleton {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(ResolverKeyLoader.class);

  /** The resolver properties. */
  private final ResolverProperties properties;

  /** The trust manager of the resolvers. */
  private final ResolverTrustManager trustManager;

  /** The bean factory, for the trust contexts. */
  private final BeanFactory beanFactory;

  /** The failures to obtain keys at startup, by resolver and trust context. */
  private final Map<String, String> startupFailures = new ConcurrentHashMap<>();

  /**
   * Constructor.
   *
   * @param properties the resolver properties
   * @param trustManager the trust manager of the resolvers
   * @param beanFactory the bean factory, for the trust contexts
   */
  public ResolverKeyLoader(final @NonNull ResolverProperties properties,
      final @NonNull ResolverTrustManager trustManager, final @NonNull BeanFactory beanFactory) {
    this.properties = Objects.requireNonNull(properties, "properties must not be null");
    this.trustManager = Objects.requireNonNull(trustManager, "trustManager must not be null");
    this.beanFactory = Objects.requireNonNull(beanFactory, "beanFactory must not be null");
  }

  /**
   * Obtains the keys of the resolvers, if they are to be loaded at startup.
   *
   * @throws IllegalStateException if keys cannot be obtained and startup is to fail then
   */
  @Override
  public void afterSingletonsInstantiated() {
    if (!this.properties.isLoadKeysAtStartup()) {
      return;
    }
    for (int i = 0; i < this.properties.getResolvers().size(); i++) {
      final ResolverProperties.Resolver resolver = this.properties.getResolvers().get(i);
      final EntityID entityId = TrustedEntities.entityId(resolver.getEntityId(),
          "%s.resolvers[%d].entity-id".formatted(ResolverProperties.PROPERTY, i));
      for (final String name : resolver.getTrustContexts()) {
        this.load(entityId,
            this.beanFactory.getBean(OidfTrustAutoConfiguration.CONTEXT_BEAN_PREFIX + name, EntityTrust.class));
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
      this.startupFailures.put("%s in '%s'".formatted(resolver, entityTrust.getName()),
          String.valueOf(e.getMessage()));
    }
  }

  /**
   * Gets the failures to obtain the keys of the resolvers at startup.
   *
   * @return the messages, by resolver and trust context, for example {@code "https://resolver.example.com in 'sc'"}
   */
  public @NonNull Map<String, String> getStartupFailures() {
    return Map.copyOf(this.startupFailures);
  }

}
