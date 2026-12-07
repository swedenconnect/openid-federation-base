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
package se.swedenconnect.oidf.base.spring.autoconfigure.core;

import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.cache.CacheStore;
import se.swedenconnect.oidf.base.cache.InMemoryCacheStore;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.JwksFetcher;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfClientProperties.StoreType;
import se.swedenconnect.oidf.base.spring.cache.RedisCacheStore;
import se.swedenconnect.oidf.base.spring.cache.SpringCacheStore;
import se.swedenconnect.oidf.base.spring.client.RestClientFederationClient;
import se.swedenconnect.oidf.base.spring.event.SpringFederationListener;

import java.time.Duration;

/**
 * Auto-configuration of the clock settings, the event listeners, the cache store, the federation client and the
 * resolver of the keys of Entity Types.
 * <p>
 * The {@link FederationListeners} have a {@link SpringFederationListener}, so that the events of the libraries reach
 * the application as Spring application events. The cache store is chosen with {@code oidf.client.cache.store}.
 * </p>
 *
 * @author Martin Lindström
 */
@AutoConfiguration(afterName = {
    "org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration",
    "org.springframework.boot.http.client.autoconfigure.imperative.ImperativeHttpClientAutoConfiguration",
    "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration",
    "org.springframework.boot.cache.autoconfigure.CacheAutoConfiguration" })
@EnableConfigurationProperties({ OidfProperties.class, OidfClientProperties.class })
public class OidfCoreAutoConfiguration {

  /** The property that selects the cache store. */
  private static final String STORE_PROPERTY = OnCacheStoreCondition.PROPERTY;

  /**
   * Creates the clock settings, with the clock skew of {@code oidf.clock.allowed-skew}.
   *
   * @param properties the properties
   * @return the clock settings
   */
  @Bean
  @ConditionalOnMissingBean
  ClockSettings oidfClockSettings(final OidfProperties properties) {
    final ClockSettings defaults = ClockSettings.defaults();
    final Duration allowedSkew = properties.getClock().getAllowedSkew();
    try {
      return allowedSkew != null ? defaults.withClockSkew(allowedSkew) : defaults;
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("%s.clock.allowed-skew: %s".formatted(OidfProperties.PREFIX, e.getMessage()), e);
    }
  }

  /**
   * Creates the event listeners, with a {@link SpringFederationListener} that publishes the events as Spring
   * application events.
   *
   * @param publisher the application event publisher
   * @return the listeners
   */
  @Bean
  @ConditionalOnMissingBean
  FederationListeners oidfFederationListeners(final ApplicationEventPublisher publisher) {
    return new FederationListeners().register(new SpringFederationListener(publisher));
  }

  /**
   * Creates the cache store in memory.
   *
   * @param properties the client properties
   * @param listeners the listeners
   * @param clockSettings the clock settings
   * @return the cache store
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnCacheStore(StoreType.MEMORY)
  CacheStore oidfCacheStore(final OidfClientProperties properties, final FederationListeners listeners,
      final ClockSettings clockSettings) {
    final Integer maxEntries = properties.getCache().getMaxEntries();
    try {
      return new InMemoryCacheStore(maxEntries != null ? maxEntries : InMemoryCacheStore.DEFAULT_MAX_ENTRIES,
          listeners, clockSettings);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException(
          "%s.cache.max-entries: %s".formatted(OidfClientProperties.PREFIX, e.getMessage()), e);
    }
  }

  /**
   * Creates the cache store in a Spring cache.
   *
   * @param properties the client properties
   * @param cacheManager the application's cache manager
   * @param clockSettings the clock settings
   * @return the cache store
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnCacheStore(StoreType.SPRING_CACHE)
  CacheStore oidfSpringCacheStore(final OidfClientProperties properties,
      final ObjectProvider<CacheManager> cacheManager, final ClockSettings clockSettings) {
    final CacheManager manager = cacheManager.getIfUnique();
    if (manager == null) {
      throw new IllegalStateException("%s is spring-cache, but there is no single CacheManager bean"
          .formatted(STORE_PROPERTY));
    }
    final String name = properties.getCache().getSpringCacheName();
    final Cache cache = manager.getCache(name);
    if (cache == null) {
      throw new IllegalStateException("%s.spring-cache-name: the cache manager has no cache named '%s'"
          .formatted(OidfClientProperties.PREFIX + ".cache", name));
    }
    return new SpringCacheStore(cache, clockSettings);
  }

  /**
   * Creates the federation client, a {@link RestClientFederationClient} with the cache store, if any, and the
   * application's HTTP client settings and request factory builder, if it has them.
   *
   * @param properties the client properties
   * @param clockSettings the clock settings
   * @param listeners the listeners
   * @param cacheStore the cache store
   * @param sslBundles the SSL bundles
   * @param requestFactoryBuilder the application's request factory builder
   * @param httpClientSettings the application's HTTP client settings
   * @return the federation client
   * @throws IllegalStateException if the settings cannot be used
   */
  @Bean
  @ConditionalOnMissingBean(FederationClient.class)
  RestClientFederationClient oidfFederationClient(final OidfClientProperties properties,
      final ClockSettings clockSettings, final FederationListeners listeners,
      final ObjectProvider<CacheStore> cacheStore, final ObjectProvider<SslBundles> sslBundles,
      final ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilder,
      final ObjectProvider<HttpClientSettings> httpClientSettings) {

    final OidfClientProperties.Cache cache = properties.getCache();
    final RestClientFederationClient.Builder builder = RestClientFederationClient.builder()
        .clockSettings(clockSettings)
        .listeners(listeners);
    if (cache.getStore() != StoreType.NONE) {
      final CacheStore store = cacheStore.getIfUnique();
      if (store == null) {
        throw new IllegalStateException(missingStore(cache.getStore()));
      }
      builder.cacheStore(store);
    }
    if (properties.getConnectTimeout() != null) {
      builder.connectTimeout(properties.getConnectTimeout());
    }
    if (properties.getReadTimeout() != null) {
      builder.readTimeout(properties.getReadTimeout());
    }
    if (properties.getSslBundle() != null) {
      final SslBundles bundles = sslBundles.getIfAvailable();
      if (bundles == null) {
        throw new IllegalStateException("%s.ssl-bundle is set, but there are no SSL bundles"
            .formatted(OidfClientProperties.PREFIX));
      }
      builder.sslBundle(bundles.getBundle(properties.getSslBundle()));
    }
    requestFactoryBuilder.ifUnique(builder::requestFactoryBuilder);
    httpClientSettings.ifUnique(builder::httpClientSettings);
    if (cache.getMode() != null) {
      builder.cacheMode(cache.getMode());
    }
    cache.getModes().forEach(builder::cacheMode);
    if (cache.getDefaultTimeToLive() != null) {
      builder.defaultTimeToLive(cache.getDefaultTimeToLive());
    }
    if (cache.getJwksTimeToLive() != null) {
      builder.jwksTimeToLive(cache.getJwksTimeToLive());
    }
    if (cache.getMetadataTimeToLive() != null) {
      builder.metadataTimeToLive(cache.getMetadataTimeToLive());
    }
    if (cache.getRefreshFactor() != null) {
      builder.refreshFactor(cache.getRefreshFactor());
    }
    if (cache.getRefreshPeriod() != null) {
      builder.refreshPeriod(cache.getRefreshPeriod());
    }
    if (cache.getRetryDelay() != null) {
      builder.retryDelay(cache.getRetryDelay());
    }
    try {
      return builder.build();
    }
    catch (final IllegalStateException | IllegalArgumentException e) {
      throw new IllegalStateException("%s: %s".formatted(OidfClientProperties.PREFIX, e.getMessage()), e);
    }
  }

  /**
   * Creates the resolver of the keys of Entity Types, which fetches through the federation client.
   *
   * @param client the federation client
   * @param clockSettings the clock settings
   * @return the resolver
   * @throws IllegalStateException if the federation client cannot fetch JWK Sets
   */
  @Bean
  @ConditionalOnMissingBean
  JwksResolver oidfJwksResolver(final FederationClient client, final ClockSettings clockSettings) {
    if (!(client instanceof final JwksFetcher fetcher)) {
      throw new IllegalStateException("The FederationClient bean must also be a JwksFetcher");
    }
    return new JwksResolver(fetcher, null, clockSettings);
  }

  /**
   * Tells what is missing for a cache store.
   *
   * @param store the kind of store
   * @return the message
   */
  private static @NonNull String missingStore(final @NonNull StoreType store) {
    return switch (store) {
      case REDIS -> "%s is redis, but Spring Data Redis is not on the class path or there is no single "
          .formatted(STORE_PROPERTY) + "StringRedisTemplate bean";
      case OTHER -> "%s is other, but there is no single CacheStore bean".formatted(STORE_PROPERTY);
      default -> "%s is %s, but there is no single CacheStore bean".formatted(STORE_PROPERTY,
          store.name().toLowerCase().replace('_', '-'));
    };
  }

  /**
   * The cache store in Redis, when Spring Data Redis is on the class path.
   */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnClass(StringRedisTemplate.class)
  static class RedisCacheStoreConfiguration {

    /**
     * Creates the cache store in Redis.
     *
     * @param properties the client properties
     * @param redisTemplate the application's Redis template
     * @param listeners the listeners
     * @param clockSettings the clock settings
     * @return the cache store
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnCacheStore(StoreType.REDIS)
    CacheStore oidfRedisCacheStore(final OidfClientProperties properties,
        final ObjectProvider<StringRedisTemplate> redisTemplate, final FederationListeners listeners,
        final ClockSettings clockSettings) {
      final StringRedisTemplate template = redisTemplate.getIfUnique();
      if (template == null) {
        throw new IllegalStateException(missingStore(StoreType.REDIS));
      }
      return new RedisCacheStore(template, properties.getCache().getRedisKeyPrefix(), listeners, clockSettings);
    }
  }

}
