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
package se.swedenconnect.oidf.base.client;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.cache.CacheStore;

import java.time.Duration;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

/**
 * How a {@link FederationClient} caches responses. The settings are normally made with the client's builder, see
 * {@link AbstractFederationClientBuilder}.
 * <p>
 * A value is used until it expires: at its {@code exp}, or, for a response without {@code exp} (a listing, a trust
 * mark status response without {@code exp}, or historical keys), at the time of the fetch plus
 * {@code defaultTimeToLive}. A trust mark without {@code exp} does not expire. A JWK Set from a {@code jwks_uri} is
 * kept for {@code jwksTimeToLive}, and a signed JWK Set until the earlier of its {@code exp} and the time of the fetch
 * plus {@code jwksTimeToLive}. Metadata fetched as a JSON document is kept for {@code metadataTimeToLive}.
 * </p>
 * <p>
 * Before it expires, a value is refreshed by {@link CacheMode#USE_CACHE} when {@code refreshFactor} of its lifetime has
 * passed. The lifetime of a statement with {@code exp} runs from its {@code iat} to its expiration time, and that of
 * a response without {@code exp} from the fetch. A trust mark without {@code exp} is refreshed when
 * {@code refreshPeriod} has passed since the fetch. A value is never refreshed sooner than {@code retryDelay} after it
 * was fetched.
 * </p>
 * <p>
 * After a failed fetch, no new fetch is made for the same entry until {@code retryDelay} has passed, except in the
 * refresh modes.
 * </p>
 *
 * @param store the cache store, or {@code null} for no caching
 * @param modes the cache mode of each endpoint
 * @param defaultTimeToLive how long a response without {@code exp} is kept, except a trust mark and a JWK Set
 * @param jwksTimeToLive how long a JWK Set is kept, at most
 * @param metadataTimeToLive how long metadata fetched as a JSON document is kept
 * @param refreshFactor the share of a value's lifetime after which it is refreshed, greater than 0 and at most 1
 * @param refreshPeriod how long after a fetch a trust mark without {@code exp} is refreshed
 * @param retryDelay how long after a failed fetch a new fetch is made, and the shortest time between two fetches of
 *     the same value
 * @param clockSettings the clock used for the cache times
 * @author Martin Lindström
 */
public record CacheSettings(@Nullable CacheStore store, @NonNull Map<FederationEndpoint, CacheMode> modes,
    @NonNull Duration defaultTimeToLive, @NonNull Duration jwksTimeToLive, @NonNull Duration metadataTimeToLive,
    double refreshFactor, @NonNull Duration refreshPeriod, @NonNull Duration retryDelay,
    @NonNull ClockSettings clockSettings) {

  /** The default time a response without {@code exp} is kept, 10 minutes. */
  public static final Duration DEFAULT_TIME_TO_LIVE = Duration.ofMinutes(10);

  /** The default time a JWK Set is kept, at most, 1 day. */
  public static final Duration DEFAULT_JWKS_TIME_TO_LIVE = Duration.ofDays(1);

  /** The default time metadata fetched as a JSON document is kept, 1 day. */
  public static final Duration DEFAULT_METADATA_TIME_TO_LIVE = Duration.ofDays(1);

  /** The default share of the lifetime after which a value is refreshed, 0.5. */
  public static final double DEFAULT_REFRESH_FACTOR = 0.5;

  /** The default refresh period of a trust mark without {@code exp}, 1 day. */
  public static final Duration DEFAULT_REFRESH_PERIOD = Duration.ofDays(1);

  /** The default retry delay after a failed fetch, 60 seconds. */
  public static final Duration DEFAULT_RETRY_DELAY = Duration.ofSeconds(60);

  /**
   * Constructor.
   *
   * @param store the cache store, or {@code null} for no caching
   * @param modes the cache mode of each endpoint; endpoints that are not given use {@link CacheMode#NO_CACHE}
   * @param defaultTimeToLive how long a response without {@code exp} is kept, except a trust mark and a JWK Set
   * @param jwksTimeToLive how long a JWK Set is kept, at most
   * @param metadataTimeToLive how long metadata fetched as a JSON document is kept
   * @param refreshFactor the share of a value's lifetime after which it is refreshed
   * @param refreshPeriod how long after a fetch a trust mark without {@code exp} is refreshed
   * @param retryDelay how long after a failed fetch a new fetch is made
   * @param clockSettings the clock used for the cache times, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if a duration is not positive, the refresh factor is not greater than 0 and at
   *     most 1, or an endpoint uses the cache and no store is given
   */
  public CacheSettings(final @Nullable CacheStore store, final @NonNull Map<FederationEndpoint, CacheMode> modes,
      final @NonNull Duration defaultTimeToLive, final @NonNull Duration jwksTimeToLive,
      final @NonNull Duration metadataTimeToLive, final double refreshFactor, final @NonNull Duration refreshPeriod,
      final @NonNull Duration retryDelay, final @Nullable ClockSettings clockSettings) {
    final Map<FederationEndpoint, CacheMode> allModes = new EnumMap<>(FederationEndpoint.class);
    for (final FederationEndpoint endpoint : FederationEndpoint.values()) {
      allModes.put(endpoint, Objects.requireNonNull(modes, "modes must not be null")
          .getOrDefault(endpoint, CacheMode.NO_CACHE));
    }
    final Map<FederationEndpoint, CacheMode> allModesCopy = Map.copyOf(allModes);
    checkPositive(defaultTimeToLive, "defaultTimeToLive");
    checkPositive(jwksTimeToLive, "jwksTimeToLive");
    checkPositive(metadataTimeToLive, "metadataTimeToLive");
    checkPositive(refreshPeriod, "refreshPeriod");
    checkPositive(retryDelay, "retryDelay");
    if (!(refreshFactor > 0 && refreshFactor <= 1)) {
      throw new IllegalArgumentException("refreshFactor must be greater than 0 and at most 1");
    }
    if (store == null && allModesCopy.values().stream().anyMatch(mode -> mode != CacheMode.NO_CACHE)) {
      throw new IllegalArgumentException("A cache store is required when an endpoint uses the cache");
    }
    this.store = store;
    this.modes = allModesCopy;
    this.defaultTimeToLive = defaultTimeToLive;
    this.jwksTimeToLive = jwksTimeToLive;
    this.metadataTimeToLive = metadataTimeToLive;
    this.refreshFactor = refreshFactor;
    this.refreshPeriod = refreshPeriod;
    this.retryDelay = retryDelay;
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Gives settings with no caching.
   *
   * @return the settings
   */
  public static @NonNull CacheSettings none() {
    return new CacheSettings(null, Map.of(), DEFAULT_TIME_TO_LIVE, DEFAULT_JWKS_TIME_TO_LIVE,
        DEFAULT_METADATA_TIME_TO_LIVE, DEFAULT_REFRESH_FACTOR, DEFAULT_REFRESH_PERIOD, DEFAULT_RETRY_DELAY, null);
  }

  /**
   * Gives the cache mode of an endpoint.
   *
   * @param endpoint the endpoint
   * @return the cache mode
   */
  public @NonNull CacheMode mode(final @NonNull FederationEndpoint endpoint) {
    return this.modes.get(endpoint);
  }

  /**
   * Checks that a duration is positive.
   *
   * @param duration the duration
   * @param name the name, for messages
   * @throws IllegalArgumentException if the duration is not positive
   */
  private static void checkPositive(final @NonNull Duration duration, final @NonNull String name) {
    if (!Objects.requireNonNull(duration, name + " must not be null").isPositive()) {
      throw new IllegalArgumentException(name + " must be positive");
    }
  }

}
