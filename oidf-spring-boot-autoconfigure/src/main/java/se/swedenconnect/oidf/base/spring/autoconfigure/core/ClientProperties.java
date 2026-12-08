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
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.NestedConfigurationProperty;
import se.swedenconnect.oidf.base.client.CacheMode;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.ValidatableProperties;

import java.time.Duration;
import java.util.EnumMap;
import java.util.Map;

/**
 * The settings of the federation client, under {@code oidf.client}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class ClientProperties implements ValidatableProperties {

  /** The property that holds these settings. */
  public static final String PROPERTY = OidfConfigurationProperties.PREFIX + ".client";

  /**
   * The connect timeout. The default is 5 seconds.
   */
  private @NonNull Duration connectTimeout = Duration.ofSeconds(5);

  /**
   * The read timeout. The default is 10 seconds.
   */
  private @NonNull Duration readTimeout = Duration.ofSeconds(10);

  /**
   * The name of a Spring SSL bundle with the TLS settings of the client, for example a trust store.
   */
  private @Nullable String sslBundle;

  /**
   * The cache settings.
   */
  @NestedConfigurationProperty
  private @NonNull Cache cache = new Cache();

  /**
   * Checks the settings: the name of the Spring cache is not blank.
   *
   * @param property the full property that holds these settings, {@value #PROPERTY}
   * @throws IllegalArgumentException if the settings are not valid
   */
  @Override
  public void validate(final @NonNull String property) throws IllegalArgumentException {
    if (this.cache.getSpringCacheName().isBlank()) {
      throw new IllegalArgumentException("%s.cache.spring-cache-name must not be blank".formatted(property));
    }
  }

  /**
   * Gets the connect timeout.
   *
   * @return the connect timeout
   */
  public @NonNull Duration getConnectTimeout() {
    return this.connectTimeout;
  }

  /**
   * Sets the connect timeout.
   *
   * @param connectTimeout the connect timeout
   */
  public void setConnectTimeout(final @NonNull Duration connectTimeout) {
    this.connectTimeout = connectTimeout;
  }

  /**
   * Gets the read timeout.
   *
   * @return the read timeout
   */
  public @NonNull Duration getReadTimeout() {
    return this.readTimeout;
  }

  /**
   * Sets the read timeout.
   *
   * @param readTimeout the read timeout
   */
  public void setReadTimeout(final @NonNull Duration readTimeout) {
    this.readTimeout = readTimeout;
  }

  /**
   * Gets the name of the SSL bundle.
   *
   * @return the name, or {@code null} for none
   */
  public @Nullable String getSslBundle() {
    return this.sslBundle;
  }

  /**
   * Sets the name of the SSL bundle.
   *
   * @param sslBundle the name, or {@code null} for none
   */
  public void setSslBundle(final @Nullable String sslBundle) {
    this.sslBundle = sslBundle;
  }

  /**
   * Gets the cache settings.
   *
   * @return the cache settings
   */
  public @NonNull Cache getCache() {
    return this.cache;
  }

  /**
   * Sets the cache settings.
   *
   * @param cache the cache settings
   */
  public void setCache(final @NonNull Cache cache) {
    this.cache = cache;
  }

  /**
   * The kinds of cache store.
   */
  public enum StoreType {

    /** A store in memory. */
    MEMORY,

    /** A store in Redis, with the application's {@code StringRedisTemplate}. */
    REDIS,

    /** A store in a Spring cache, from the application's {@code CacheManager}. */
    SPRING_CACHE,

    /** The application's own {@code CacheStore} bean. */
    OTHER,

    /** No cache. */
    NONE
  }

  /**
   * The cache settings of the federation client.
   */
  public static class Cache {

    /**
     * The cache store. The default is memory.
     */
    private @NonNull StoreType store = StoreType.MEMORY;

    /**
     * The most entries the store in memory holds. The default is 10000.
     */
    private int maxEntries = 10000;

    /**
     * The name of the Spring cache, for the store spring-cache. The default is "oidf".
     */
    private @NonNull String springCacheName = "oidf";

    /**
     * The prefix of the Redis keys, for the store redis. The default is "oidf:".
     */
    private @NonNull String redisKeyPrefix = "oidf:";

    /**
     * The cache mode of all endpoints. The default is use-cache with a store and no-cache without one.
     */
    private @Nullable CacheMode mode;

    /**
     * The cache mode per endpoint, overriding the mode of all endpoints.
     */
    private @NonNull Map<FederationEndpoint, CacheMode> modes = new EnumMap<>(FederationEndpoint.class);

    /**
     * How long a response without exp is kept. The default is 10 minutes.
     */
    private @NonNull Duration defaultTimeToLive = Duration.ofMinutes(10);

    /**
     * How long a JWK Set is kept, at most. The default is 1 day.
     */
    private @NonNull Duration jwksTimeToLive = Duration.ofDays(1);

    /**
     * How long metadata fetched as a JSON document is kept. The default is 1 day.
     */
    private @NonNull Duration metadataTimeToLive = Duration.ofDays(1);

    /**
     * The share of a value's lifetime after which it is refreshed. The default is 0.5.
     */
    private double refreshFactor = 0.5;

    /**
     * How long after a fetch a trust mark without exp is refreshed. The default is 1 day.
     */
    private @NonNull Duration refreshPeriod = Duration.ofDays(1);

    /**
     * How long after a failed fetch a new fetch is made. The default is 60 seconds.
     */
    private @NonNull Duration retryDelay = Duration.ofSeconds(60);

    /**
     * Gets the cache store.
     *
     * @return the cache store
     */
    public @NonNull StoreType getStore() {
      return this.store;
    }

    /**
     * Sets the cache store.
     *
     * @param store the cache store
     */
    public void setStore(final @NonNull StoreType store) {
      this.store = store;
    }

    /**
     * Gets the most entries the store in memory holds.
     *
     * @return the number
     */
    public int getMaxEntries() {
      return this.maxEntries;
    }

    /**
     * Sets the most entries the store in memory holds.
     *
     * @param maxEntries the number
     */
    public void setMaxEntries(final int maxEntries) {
      this.maxEntries = maxEntries;
    }

    /**
     * Gets the name of the Spring cache.
     *
     * @return the name
     */
    public @NonNull String getSpringCacheName() {
      return this.springCacheName;
    }

    /**
     * Sets the name of the Spring cache.
     *
     * @param springCacheName the name
     */
    public void setSpringCacheName(final @NonNull String springCacheName) {
      this.springCacheName = springCacheName;
    }

    /**
     * Gets the prefix of the Redis keys.
     *
     * @return the prefix
     */
    public @NonNull String getRedisKeyPrefix() {
      return this.redisKeyPrefix;
    }

    /**
     * Sets the prefix of the Redis keys.
     *
     * @param redisKeyPrefix the prefix
     */
    public void setRedisKeyPrefix(final @NonNull String redisKeyPrefix) {
      this.redisKeyPrefix = redisKeyPrefix;
    }

    /**
     * Gets the cache mode of all endpoints.
     *
     * @return the cache mode, or {@code null} for use-cache with a store and no-cache without one
     */
    public @Nullable CacheMode getMode() {
      return this.mode;
    }

    /**
     * Sets the cache mode of all endpoints.
     *
     * @param mode the cache mode, or {@code null} for use-cache with a store and no-cache without one
     */
    public void setMode(final @Nullable CacheMode mode) {
      this.mode = mode;
    }

    /**
     * Gets the cache mode per endpoint.
     *
     * @return the cache modes
     */
    public @NonNull Map<FederationEndpoint, CacheMode> getModes() {
      return this.modes;
    }

    /**
     * Sets the cache mode per endpoint.
     *
     * @param modes the cache modes
     */
    public void setModes(final @NonNull Map<FederationEndpoint, CacheMode> modes) {
      this.modes = modes;
    }

    /**
     * Gets how long a response without exp is kept.
     *
     * @return the time
     */
    public @NonNull Duration getDefaultTimeToLive() {
      return this.defaultTimeToLive;
    }

    /**
     * Sets how long a response without exp is kept.
     *
     * @param defaultTimeToLive the time
     */
    public void setDefaultTimeToLive(final @NonNull Duration defaultTimeToLive) {
      this.defaultTimeToLive = defaultTimeToLive;
    }

    /**
     * Gets how long a JWK Set is kept, at most.
     *
     * @return the time
     */
    public @NonNull Duration getJwksTimeToLive() {
      return this.jwksTimeToLive;
    }

    /**
     * Sets how long a JWK Set is kept, at most.
     *
     * @param jwksTimeToLive the time
     */
    public void setJwksTimeToLive(final @NonNull Duration jwksTimeToLive) {
      this.jwksTimeToLive = jwksTimeToLive;
    }

    /**
     * Gets how long metadata fetched as a JSON document is kept.
     *
     * @return the time
     */
    public @NonNull Duration getMetadataTimeToLive() {
      return this.metadataTimeToLive;
    }

    /**
     * Sets how long metadata fetched as a JSON document is kept.
     *
     * @param metadataTimeToLive the time
     */
    public void setMetadataTimeToLive(final @NonNull Duration metadataTimeToLive) {
      this.metadataTimeToLive = metadataTimeToLive;
    }

    /**
     * Gets the share of a value's lifetime after which it is refreshed.
     *
     * @return the share
     */
    public double getRefreshFactor() {
      return this.refreshFactor;
    }

    /**
     * Sets the share of a value's lifetime after which it is refreshed.
     *
     * @param refreshFactor the share
     */
    public void setRefreshFactor(final double refreshFactor) {
      this.refreshFactor = refreshFactor;
    }

    /**
     * Gets how long after a fetch a trust mark without exp is refreshed.
     *
     * @return the time
     */
    public @NonNull Duration getRefreshPeriod() {
      return this.refreshPeriod;
    }

    /**
     * Sets how long after a fetch a trust mark without exp is refreshed.
     *
     * @param refreshPeriod the time
     */
    public void setRefreshPeriod(final @NonNull Duration refreshPeriod) {
      this.refreshPeriod = refreshPeriod;
    }

    /**
     * Gets how long after a failed fetch a new fetch is made.
     *
     * @return the time
     */
    public @NonNull Duration getRetryDelay() {
      return this.retryDelay;
    }

    /**
     * Sets how long after a failed fetch a new fetch is made.
     *
     * @param retryDelay the time
     */
    public void setRetryDelay(final @NonNull Duration retryDelay) {
      this.retryDelay = retryDelay;
    }
  }

}
