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
import org.springframework.core.env.Environment;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.web.client.RestClient;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.cache.CacheStore;
import se.swedenconnect.oidf.base.cache.InMemoryCacheStore;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.JwksFetcher;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.ClientProperties.StoreType;
import se.swedenconnect.oidf.base.spring.cache.RedisCacheStore;
import se.swedenconnect.oidf.base.spring.cache.SpringCacheStore;
import se.swedenconnect.oidf.base.spring.client.FederationClientRequestObservationConvention;
import se.swedenconnect.oidf.base.spring.client.RestClientFederationClient;
import se.swedenconnect.oidf.base.spring.event.SpringFederationListener;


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
@EnableConfigurationProperties(OidfConfigurationProperties.class)
public class OidfCoreAutoConfiguration {

  /** The property that selects the cache store. */
  private static final String STORE_PROPERTY = OnCacheStoreCondition.PROPERTY;

  /** Spring Boot's setting of the name of the HTTP client observations. */
  static final String OBSERVATION_NAME_PROPERTY = "management.observations.http.client.requests.name";

  /**
   * Creates the clock settings, with the clock skew of {@code oidf.clock.allowed-skew}.
   *
   * @param properties the properties
   * @return the clock settings
   */
  @Bean
  @ConditionalOnMissingBean
  ClockSettings oidfClockSettings(final OidfConfigurationProperties properties) {
    try {
      return ClockSettings.defaults().withClockSkew(properties.getClock().getAllowedSkew());
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException(
          "%s.clock.allowed-skew: %s".formatted(OidfConfigurationProperties.PREFIX, e.getMessage()), e);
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
   * @param properties the properties
   * @param listeners the listeners
   * @param clockSettings the clock settings
   * @return the cache store
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnCacheStore(StoreType.MEMORY)
  CacheStore oidfCacheStore(final OidfConfigurationProperties properties, final FederationListeners listeners,
      final ClockSettings clockSettings) {
    try {
      return new InMemoryCacheStore(properties.getClient().getCache().getMaxEntries(), listeners, clockSettings);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException(
          "%s.cache.max-entries: %s".formatted(ClientProperties.PROPERTY, e.getMessage()), e);
    }
  }

  /**
   * Creates the cache store in a Spring cache.
   *
   * @param properties the properties
   * @param cacheManager the application's cache manager
   * @param clockSettings the clock settings
   * @return the cache store
   */
  @Bean
  @ConditionalOnMissingBean
  @ConditionalOnCacheStore(StoreType.SPRING_CACHE)
  CacheStore oidfSpringCacheStore(final OidfConfigurationProperties properties,
      final ObjectProvider<CacheManager> cacheManager, final ClockSettings clockSettings) {
    final CacheManager manager = cacheManager.getIfUnique();
    if (manager == null) {
      throw new IllegalStateException("%s is spring-cache, but there is no single CacheManager bean"
          .formatted(STORE_PROPERTY));
    }
    final String name = properties.getClient().getCache().getSpringCacheName();
    final Cache cache = manager.getCache(name);
    if (cache == null) {
      throw new IllegalStateException("%s.spring-cache-name: the cache manager has no cache named '%s'"
          .formatted(ClientProperties.PROPERTY + ".cache", name));
    }
    return new SpringCacheStore(cache, clockSettings);
  }

  /**
   * Creates the federation client, a {@link RestClientFederationClient} with the cache store, if any, and the
   * application's HTTP client settings, request factory builder and {@link RestClient.Builder}, if it has them. The
   * entities in {@code client.name} of {@code http.client.requests} follow {@code oidf.metrics}, and the name of the
   * observations follows {@value #OBSERVATION_NAME_PROPERTY}. Last, the {@link FederationClientCustomizer}s adjust
   * the builder.
   *
   * @param oidfProperties the properties
   * @param clockSettings the clock settings
   * @param listeners the listeners
   * @param cacheStore the cache store
   * @param sslBundles the SSL bundles
   * @param requestFactoryBuilder the application's request factory builder
   * @param httpClientSettings the application's HTTP client settings
   * @param restClientBuilder the application's REST client builder
   * @param customizers the customizers of the builder
   * @param environment the environment
   * @return the federation client
   * @throws IllegalStateException if the settings cannot be used
   */
  @Bean
  @ConditionalOnMissingBean(FederationClient.class)
  RestClientFederationClient oidfFederationClient(final OidfConfigurationProperties oidfProperties,
      final ClockSettings clockSettings, final FederationListeners listeners,
      final ObjectProvider<CacheStore> cacheStore, final ObjectProvider<SslBundles> sslBundles,
      final ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilder,
      final ObjectProvider<HttpClientSettings> httpClientSettings,
      final ObjectProvider<RestClient.Builder> restClientBuilder,
      final ObjectProvider<FederationClientCustomizer> customizers, final Environment environment) {

    final ClientProperties properties = oidfProperties.getClient();
    final ClientProperties.Cache cache = properties.getCache();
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
    builder.connectTimeout(properties.getConnectTimeout())
        .readTimeout(properties.getReadTimeout());
    if (properties.getSslBundle() != null) {
      final SslBundles bundles = sslBundles.getIfAvailable();
      if (bundles == null) {
        throw new IllegalStateException("%s.ssl-bundle is set, but there are no SSL bundles"
            .formatted(ClientProperties.PROPERTY));
      }
      builder.sslBundle(bundles.getBundle(properties.getSslBundle()));
    }
    requestFactoryBuilder.ifUnique(builder::requestFactoryBuilder);
    httpClientSettings.ifUnique(builder::httpClientSettings);
    restClientBuilder.ifUnique(builder::restClientBuilder);
    builder.observationConvention(new FederationClientRequestObservationConvention(
        oidfProperties.getMetrics().toEntityTagPolicy(), environment.getProperty(OBSERVATION_NAME_PROPERTY)));
    if (cache.getMode() != null) {
      builder.cacheMode(cache.getMode());
    }
    cache.getModes().forEach(builder::cacheMode);
    builder.defaultTimeToLive(cache.getDefaultTimeToLive())
        .jwksTimeToLive(cache.getJwksTimeToLive())
        .metadataTimeToLive(cache.getMetadataTimeToLive())
        .refreshFactor(cache.getRefreshFactor())
        .refreshPeriod(cache.getRefreshPeriod())
        .retryDelay(cache.getRetryDelay());
    customizers.orderedStream().forEach(customizer -> customizer.customize(builder));
    try {
      return builder.build();
    }
    catch (final IllegalStateException | IllegalArgumentException e) {
      throw new IllegalStateException("%s: %s".formatted(ClientProperties.PROPERTY, e.getMessage()), e);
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
     * @param properties the properties
     * @param redisTemplate the application's Redis template
     * @param listeners the listeners
     * @param clockSettings the clock settings
     * @return the cache store
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnCacheStore(StoreType.REDIS)
    CacheStore oidfRedisCacheStore(final OidfConfigurationProperties properties,
        final ObjectProvider<StringRedisTemplate> redisTemplate, final FederationListeners listeners,
        final ClockSettings clockSettings) {
      final StringRedisTemplate template = redisTemplate.getIfUnique();
      if (template == null) {
        throw new IllegalStateException(missingStore(StoreType.REDIS));
      }
      return new RedisCacheStore(template, properties.getClient().getCache().getRedisKeyPrefix(), listeners,
          clockSettings);
    }
  }

}
