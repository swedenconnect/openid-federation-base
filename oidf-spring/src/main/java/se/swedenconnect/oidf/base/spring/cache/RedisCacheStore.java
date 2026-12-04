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
package se.swedenconnect.oidf.base.spring.cache;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.DefaultStringRedisConnection;
import org.springframework.data.redis.connection.SetCondition;
import org.springframework.data.redis.connection.StringRedisConnection;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.types.Expiration;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.cache.CacheEntry;
import se.swedenconnect.oidf.base.cache.CacheEntryMetadata;
import se.swedenconnect.oidf.base.cache.CacheStore;
import se.swedenconnect.oidf.base.event.CacheEntryUnreadableEvent;
import se.swedenconnect.oidf.base.event.CacheStoreListener;
import se.swedenconnect.oidf.base.event.FederationListeners;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * A {@link CacheStore} on Spring Data Redis, for federation data shared by several instances of an application.
 * Spring Data Redis is an optional dependency of {@code oidf-spring} and must be added by the application that uses
 * this class.
 * <p>
 * An entry is stored as the JSON object written by {@link CacheEntry#serialize()}, under the cache key with a prefix,
 * by default {@value #DEFAULT_KEY_PREFIX}. The time to live of the key is the time until the entry expires,
 * {@link CacheEntryMetadata#expirationTime()}. An entry that does not expire is stored without a time to live, and an
 * entry that has already expired is not stored. An entry that has expired by the store's clock is treated as missing
 * when it is read, in case the clock of the Redis server differs.
 * </p>
 * <p>
 * {@link #putLastError(String, CacheEntryMetadata.LastError)} reads the entry and writes it back in a Redis
 * transaction that is dropped if another node changes the key in between ({@code WATCH}, {@code MULTI} and
 * {@code EXEC}). The update is then tried again, at most {@value #MAX_ATTEMPTS} times in all.
 * </p>
 *
 * @author Martin Lindström
 */
public class RedisCacheStore implements CacheStore {

  /** The default prefix of the keys. */
  public static final String DEFAULT_KEY_PREFIX = "oidf:";

  /** The number of attempts to record a failed fetch when other nodes change the key. */
  static final int MAX_ATTEMPTS = 3;

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(RedisCacheStore.class);

  /** The Redis template. */
  private final StringRedisTemplate template;

  /** The prefix of the keys. */
  private final String keyPrefix;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** The listeners. */
  private final FederationListeners listeners;

  /**
   * Constructor.
   *
   * @param template the Redis template
   * @param keyPrefix the prefix of the keys, {@code null} for {@value #DEFAULT_KEY_PREFIX}, or empty for none
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   */
  public RedisCacheStore(final @NonNull StringRedisTemplate template, final @Nullable String keyPrefix,
      final @Nullable ClockSettings clockSettings) {
    this(template, keyPrefix, null, clockSettings);
  }

  /**
   * Constructor.
   *
   * @param template the Redis template
   * @param keyPrefix the prefix of the keys, {@code null} for {@value #DEFAULT_KEY_PREFIX}, or empty for none
   * @param listeners the listeners, of which the store calls the {@link CacheStoreListener}s, or {@code null} for
   *     none
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   */
  public RedisCacheStore(final @NonNull StringRedisTemplate template, final @Nullable String keyPrefix,
      final @Nullable FederationListeners listeners, final @Nullable ClockSettings clockSettings) {
    this.listeners = listeners != null ? listeners : new FederationListeners();
    this.template = Objects.requireNonNull(template, "template must not be null");
    this.keyPrefix = keyPrefix != null ? keyPrefix : DEFAULT_KEY_PREFIX;
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Gets an entry. An entry that cannot be read is logged, deleted and treated as missing. An entry that has expired
   * is treated as missing.
   *
   * @param key the key
   * @return the entry, or {@code null} if there is none or it has expired
   */
  @Override
  public @Nullable CacheEntry get(final @NonNull String key) {
    final String redisKey = this.redisKey(key);
    final CacheEntry entry = this.parse(redisKey, this.template.opsForValue().get(redisKey));
    final boolean usable = entry != null && !entry.metadata().isExpired(this.clockSettings.now());
    log.trace("Read the cache entry {}: {}", redisKey, entry == null ? "none" : usable ? "found" : "expired");
    return usable ? entry : null;
  }

  /** {@inheritDoc} */
  @Override
  public void put(final @NonNull String key, final @NonNull CacheEntry entry) {
    Objects.requireNonNull(entry, "entry must not be null");
    final String redisKey = this.redisKey(key);
    final Duration timeToLive = this.timeToLive(entry);
    if (timeToLive == null) {
      this.template.opsForValue().set(redisKey, entry.serialize());
      log.trace("Wrote the cache entry {} without time to live", redisKey);
    }
    else if (timeToLive.isPositive()) {
      this.template.opsForValue().set(redisKey, entry.serialize(), timeToLive);
      log.trace("Wrote the cache entry {} with the time to live {}", redisKey, timeToLive);
    }
    else {
      this.template.delete(redisKey);
      log.trace("Deleted the cache entry {}, which has expired", redisKey);
    }
  }

  /**
   * Records a failed fetch, as described in {@link CacheStore#putLastError(String, CacheEntryMetadata.LastError)}. The
   * update is made in a Redis transaction, and tried again if another node changes the entry in between.
   */
  @Override
  public void putLastError(final @NonNull String key, final CacheEntryMetadata.@NonNull LastError lastError) {
    Objects.requireNonNull(lastError, "lastError must not be null");
    final String redisKey = this.redisKey(key);
    for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      if (Boolean.TRUE.equals(this.template.execute(
          connection -> this.putLastError(new DefaultStringRedisConnection(connection), redisKey, lastError), true))) {
        log.trace("Recorded a failed fetch in the cache entry {}", redisKey);
        return;
      }
    }
    log.debug("The failed fetch for {} was not recorded, since other nodes changed the entry {} times", key,
        MAX_ATTEMPTS);
  }

  /** {@inheritDoc} */
  @Override
  public void remove(final @NonNull String key) {
    this.template.delete(this.redisKey(key));
    log.trace("Deleted the cache entry {}", this.redisKey(key));
  }

  /**
   * Records a failed fetch in a transaction.
   *
   * @param connection the connection
   * @param redisKey the Redis key
   * @param lastError the failed fetch
   * @return whether the transaction was carried out
   */
  private boolean putLastError(final @NonNull StringRedisConnection connection, final @NonNull String redisKey,
      final CacheEntryMetadata.@NonNull LastError lastError) {
    connection.watch(redisKey.getBytes(StandardCharsets.UTF_8));
    final CacheEntry current = this.parse(redisKey, connection.get(redisKey));
    final CacheEntry entry = current != null && !current.metadata().isExpired(this.clockSettings.now())
        ? current.withLastError(lastError)
        : new CacheEntry(null, CacheEntryMetadata.failed(lastError));
    final Duration timeToLive = this.timeToLive(entry);
    connection.multi();
    if (timeToLive == null) {
      connection.set(redisKey, entry.serialize());
    }
    else if (timeToLive.isPositive()) {
      connection.set(redisKey, entry.serialize(), SetCondition.upsert(), Expiration.from(timeToLive));
    }
    else {
      connection.del(redisKey);
    }
    final List<Object> result = connection.exec();
    return result != null && !result.isEmpty();
  }

  /**
   * Gives the time to live of an entry.
   *
   * @param entry the entry
   * @return the time until the entry expires, which is not positive if it has expired, or {@code null} if it does not
   *     expire
   */
  private @Nullable Duration timeToLive(final @NonNull CacheEntry entry) {
    final Instant expirationTime = entry.metadata().expirationTime();
    return expirationTime != null ? Duration.between(this.clockSettings.now(), expirationTime) : null;
  }

  /**
   * Reads a stored entry. An entry that cannot be read is logged and deleted.
   *
   * @param redisKey the Redis key
   * @param value the stored value, or {@code null}
   * @return the entry, or {@code null} if there is none or it cannot be read
   */
  private @Nullable CacheEntry parse(final @NonNull String redisKey, final @Nullable String value) {
    if (value == null) {
      return null;
    }
    try {
      return CacheEntry.parse(value);
    }
    catch (final ParseException e) {
      log.warn("The cache entry {} cannot be read and is removed: {}", redisKey, e.getMessage());
      this.template.delete(redisKey);
      this.listeners.publish(CacheStoreListener.class,
          () -> new CacheEntryUnreadableEvent(this.clockSettings.now(), redisKey, e.getMessage()),
          CacheStoreListener::onEntryUnreadable);
      return null;
    }
  }

  /**
   * Gives the Redis key for a cache key.
   *
   * @param key the cache key
   * @return the Redis key
   */
  private @NonNull String redisKey(final @NonNull String key) {
    return this.keyPrefix + Objects.requireNonNull(key, "key must not be null");
  }

}
