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
package se.swedenconnect.oidf.base.cache;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.JSONArrayUtils;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.model.AbstractFederationJwt;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.HistoricalKeysJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;

import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * Caches fetched values of one type in a {@link CacheStore}, and parses them when they are read.
 * <p>
 * The key is the URL of the request that gave the value, so a store can hold values of all types. An expired value is
 * never returned, and a value that cannot be parsed is treated as missing. Expiry is checked with the clock of the
 * {@link ClockSettings}. Signatures are not verified when a value is read; that is done before the value is cached.
 * </p>
 * <p>
 * A failed fetch is recorded with {@link #recordError(String, FetchError, Duration)}, so that the source is not asked
 * again until a retry delay has passed.
 * </p>
 *
 * @param <T> the type of the cached values
 * @author Martin Lindström
 */
public class FederationFetchCache<T> {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(FederationFetchCache.class);

  /** The store. */
  private final CacheStore store;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** Parses a stored string into a value. */
  private final ValueParser<T> parser;

  /** Writes a value to the string that is stored. */
  private final Function<T, String> serializer;

  /**
   * Parses a stored string into a value.
   *
   * @param <T> the type of the value
   */
  @FunctionalInterface
  public interface ValueParser<T> {

    /**
     * Parses a stored string.
     *
     * @param value the stored string
     * @return the value
     * @throws FederationValidationException if the string cannot be parsed
     */
    @NonNull T parse(final @NonNull String value) throws FederationValidationException;
  }

  /**
   * Constructor.
   *
   * @param store the store
   * @param parser parses a stored string into a value
   * @param serializer writes a value to the string that is stored
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   */
  public FederationFetchCache(final @NonNull CacheStore store, final @NonNull ValueParser<T> parser,
      final @NonNull Function<T, String> serializer, final @Nullable ClockSettings clockSettings) {
    this.store = Objects.requireNonNull(store, "store must not be null");
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    this.parser = Objects.requireNonNull(parser, "parser must not be null");
    this.serializer = Objects.requireNonNull(serializer, "serializer must not be null");
  }

  /**
   * Creates a cache for Entity Configurations.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<EntityConfigurationJwt> entityConfigurations(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, EntityConfigurationJwt::parse,
        AbstractFederationJwt::serialize, clockSettings);
  }

  /**
   * Creates a cache for Subordinate Statements.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<SubordinateStatementJwt> subordinateStatements(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, SubordinateStatementJwt::parse,
        AbstractFederationJwt::serialize, clockSettings);
  }

  /**
   * Creates a cache for Trust Marks.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<TrustMarkJwt> trustMarks(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, TrustMarkJwt::parse,
        AbstractFederationJwt::serialize, clockSettings);
  }

  /**
   * Creates a cache for Trust Mark Status Responses.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<TrustMarkStatusResponseJwt> trustMarkStatusResponses(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, TrustMarkStatusResponseJwt::parse,
        AbstractFederationJwt::serialize, clockSettings);
  }

  /**
   * Creates a cache for resolve responses.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<ResolveResponseJwt> resolveResponses(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, ResolveResponseJwt::parse,
        AbstractFederationJwt::serialize, clockSettings);
  }

  /**
   * Creates a cache for historical keys responses.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<HistoricalKeysJwt> historicalKeys(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, HistoricalKeysJwt::parse,
        AbstractFederationJwt::serialize, clockSettings);
  }

  /**
   * Creates a cache for JWK Sets fetched from a {@code jwks_uri}. The sets are stored as JSON, with public keys only.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<JWKSet> jwkSets(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, value -> {
      try {
        return JWKSet.parse(value);
      }
      catch (final ParseException e) {
        throw new FederationValidationException(ErrorCodes.INVALID_JWKS, "Not a JWK Set: " + e.getMessage(), e);
      }
    }, jwkSet -> jwkSet.toString(true), clockSettings);
  }

  /**
   * Creates a cache for signed JWK Sets.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<SignedJwksJwt> signedJwkSets(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, SignedJwksJwt::parse, AbstractFederationJwt::serialize, clockSettings);
  }

  /**
   * Creates a cache for metadata fetched as a JSON document. The metadata is stored as a JSON object.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<Map<String, Object>> metadata(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, FederationFetchCache::parseJsonObject, JSONObjectUtils::toJSONString,
        clockSettings);
  }

  /**
   * Creates a cache for lists of entity identifiers, the responses of the subordinate listing and trust marked
   * listing endpoints. The lists are stored as JSON arrays.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FederationFetchCache<List<EntityID>> entityIdLists(
      final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
    return new FederationFetchCache<>(store, EntityIdentifierUtils::parseList,
        entityIds -> JSONArrayUtils.toJSONString(entityIds.stream().map(EntityID::getValue).toList()), clockSettings);
  }

  /**
   * Gets a value with its metadata.
   * <p>
   * The value is missing from the result if it has expired or cannot be parsed, while the entry still holds a last
   * error whose retry time has not passed. An entry that cannot be parsed is not removed; the next successful fetch
   * replaces it.
   * </p>
   *
   * @param key the key
   * @return the value with its metadata, or {@code null} if there is neither a valid value nor a last error
   */
  public @Nullable CachedValue<T> get(final @NonNull String key) {
    final CacheEntry entry = this.store.get(Objects.requireNonNull(key, "key must not be null"));
    if (entry == null) {
      return null;
    }
    final Instant now = this.clockSettings.now();
    final CacheEntryMetadata metadata = entry.metadata();
    if (metadata.isExpired(now)) {
      this.store.remove(key);
      return null;
    }
    final T value = metadata.isValueExpired(now) ? null : this.parse(key, entry);
    if (value == null && metadata.lastError() == null) {
      return null;
    }
    return new CachedValue<>(value, metadata);
  }

  /**
   * Stores a value that was just fetched. The time of the last successful fetch is set to now, and any last error is
   * cleared. A value that has already expired is not stored, and an existing entry for the key is then removed.
   *
   * @param key the key
   * @param value the value
   * @param expirationTime the time when the value expires, or {@code null} if it does not expire
   */
  public void put(final @NonNull String key, final @NonNull T value, final @Nullable Instant expirationTime) {
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(value, "value must not be null");
    final CacheEntryMetadata metadata = CacheEntryMetadata.fetched(expirationTime, this.clockSettings.now());
    if (metadata.isExpired(Objects.requireNonNull(metadata.lastFetched()))) {
      this.store.remove(key);
      return;
    }
    final CacheEntry entry = new CacheEntry(this.serializer.apply(value), metadata);
    entry.setParsedValue(this.parser, value);
    this.store.put(key, entry);
  }

  /**
   * Records a failed fetch, so that no new fetch is made until the retry delay has passed. If the entry has a valid
   * value, only the last error is written and the value is kept. Otherwise an entry with only the last error is
   * written.
   *
   * @param key the key
   * @param error the error of the failed fetch
   * @param retryDelay the time to wait before a new fetch is made
   * @throws IllegalArgumentException if {@code retryDelay} is not positive
   */
  public void recordError(final @NonNull String key, final @NonNull FetchError error,
      final @NonNull Duration retryDelay) {
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(error, "error must not be null");
    if (!Objects.requireNonNull(retryDelay, "retryDelay must not be null").isPositive()) {
      throw new IllegalArgumentException("retryDelay must be positive");
    }
    final Instant now = this.clockSettings.now();
    this.store.putLastError(key, new CacheEntryMetadata.LastError(error, now, now.plus(retryDelay)));
  }

  /**
   * Removes a value.
   *
   * @param key the key
   */
  public void remove(final @NonNull String key) {
    this.store.remove(key);
  }

  /**
   * Parses the value of an entry, or gives the value that was parsed before.
   *
   * @param key the key, for logging
   * @param entry the entry, which has a value
   * @return the parsed value, or {@code null} if the value cannot be parsed
   */
  private @Nullable T parse(final @NonNull String key, final @NonNull CacheEntry entry) {
    @SuppressWarnings("unchecked") final T parsed = (T) entry.getParsedValue(this.parser);
    if (parsed != null) {
      return parsed;
    }
    try {
      final T value = this.parser.parse(Objects.requireNonNull(entry.value()));
      entry.setParsedValue(this.parser, value);
      return value;
    }
    catch (final FederationValidationException e) {
      log.warn("Cache entry '{}' cannot be parsed and is not used: {}", key, e.getMessage());
      return null;
    }
  }

  /**
   * Parses a JSON object.
   *
   * @param value the JSON
   * @return the object, which cannot be modified at the top level
   * @throws FederationValidationException if the value is not a JSON object
   */
  private static @NonNull Map<String, Object> parseJsonObject(final @NonNull String value)
      throws FederationValidationException {
    try {
      return Collections.unmodifiableMap(com.nimbusds.oauth2.sdk.util.JSONObjectUtils.parse(value));
    }
    catch (final com.nimbusds.oauth2.sdk.ParseException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_JSON, "Not a JSON object: " + e.getMessage(), e);
    }
  }

}
