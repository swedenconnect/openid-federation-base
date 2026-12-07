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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.cache.CacheStore;
import se.swedenconnect.oidf.base.client.auth.ClientAuthenticationCallback;
import se.swedenconnect.oidf.base.event.FederationListeners;

import javax.net.ssl.SSLContext;
import javax.net.ssl.X509TrustManager;
import java.security.KeyStore;
import java.time.Duration;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

/**
 * Base class for the builders of the {@link FederationClient} implementations. It holds the settings for the HTTP
 * connection that all implementations have, and each implementation turns them into its own HTTP client. It also holds
 * the cache settings, see {@link CacheSettings}.
 * <p>
 * By default, the connect timeout is 5 seconds and the read timeout 10 seconds, and the trusted certificates of the
 * JDK are used. A trust store cannot be combined with an {@link SSLContext}, and trust all cannot be combined with
 * either.
 * </p>
 * <p>
 * There is no cache by default. When a {@link CacheStore} is given, all endpoints use {@link CacheMode#USE_CACHE}
 * unless another mode is set. A cache mode other than {@link CacheMode#NO_CACHE} requires a store.
 * </p>
 *
 * @param <C> the type of the client
 * @param <B> the type of the builder
 * @author Martin Lindström
 */
public abstract class AbstractFederationClientBuilder<C extends AbstractFederationClient,
    B extends AbstractFederationClientBuilder<C, B>> {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(AbstractFederationClientBuilder.class);

  /** The default connect timeout, 5 seconds. */
  public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(5);

  /** The default read timeout, 10 seconds. */
  public static final Duration DEFAULT_READ_TIMEOUT = Duration.ofSeconds(10);

  /** The connect timeout, or {@code null} if not set. */
  private @Nullable Duration connectTimeout;

  /** The read timeout, or {@code null} if not set. */
  private @Nullable Duration readTimeout;

  /** The trust store, or {@code null}. */
  private @Nullable KeyStore trustStore;

  /** The SSL context, or {@code null}. */
  private @Nullable SSLContext sslContext;

  /** Whether host names are verified. */
  private boolean hostnameVerification = true;

  /** Whether any server is trusted. */
  private boolean trustAll;

  /** The cache store, or {@code null}. */
  private @Nullable CacheStore cacheStore;

  /** The clock settings for the cache. */
  private ClockSettings clockSettings = ClockSettings.defaults();

  /** The cache mode of all endpoints, or {@code null} if not set. */
  private @Nullable CacheMode cacheMode;

  /** The cache modes set per endpoint. */
  private final Map<FederationEndpoint, CacheMode> endpointCacheModes = new EnumMap<>(FederationEndpoint.class);

  /** How long a response without {@code exp} is kept. */
  private Duration defaultTimeToLive = CacheSettings.DEFAULT_TIME_TO_LIVE;

  /** How long a JWK Set is kept, at most. */
  private Duration jwksTimeToLive = CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE;

  /** How long metadata fetched as a JSON document is kept. */
  private Duration metadataTimeToLive = CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE;

  /** The share of the lifetime after which a value is refreshed. */
  private double refreshFactor = CacheSettings.DEFAULT_REFRESH_FACTOR;

  /** The refresh period of a value without expiration time. */
  private Duration refreshPeriod = CacheSettings.DEFAULT_REFRESH_PERIOD;

  /** The retry delay after a failed fetch. */
  private Duration retryDelay = CacheSettings.DEFAULT_RETRY_DELAY;

  /** The listeners, or {@code null}. */
  private @Nullable FederationListeners listeners;

  /** The client authentication callback, or {@code null}. */
  private @Nullable ClientAuthenticationCallback clientAuthentication;

  /**
   * Gives this builder.
   *
   * @return this builder
   */
  protected abstract @NonNull B self();

  /**
   * Builds the client.
   *
   * @return the client
   * @throws IllegalStateException if settings that cannot be combined are set
   */
  public abstract @NonNull C build();

  /**
   * Sets the time within which a connection must be made. The default is 5 seconds.
   *
   * @param connectTimeout the connect timeout
   * @return the builder
   * @throws IllegalArgumentException if the timeout is not positive
   */
  public @NonNull B connectTimeout(final @NonNull Duration connectTimeout) {
    this.connectTimeout = checkTimeout(connectTimeout, "connectTimeout");
    return this.self();
  }

  /**
   * Sets the time within which a request must be answered. The default is 10 seconds.
   *
   * @param readTimeout the read timeout
   * @return the builder
   * @throws IllegalArgumentException if the timeout is not positive
   */
  public @NonNull B readTimeout(final @NonNull Duration readTimeout) {
    this.readTimeout = checkTimeout(readTimeout, "readTimeout");
    return this.self();
  }

  /**
   * Sets the trust store holding the certificates that TLS servers are trusted by, instead of those of the JDK.
   *
   * @param trustStore the trust store
   * @return the builder
   */
  public @NonNull B trustStore(final @NonNull KeyStore trustStore) {
    this.trustStore = Objects.requireNonNull(trustStore, "trustStore must not be null");
    return this.self();
  }

  /**
   * Sets the {@link SSLContext}, for TLS settings that the builder does not have.
   *
   * @param sslContext the SSL context
   * @return the builder
   */
  public @NonNull B sslContext(final @NonNull SSLContext sslContext) {
    this.sslContext = Objects.requireNonNull(sslContext, "sslContext must not be null");
    return this.self();
  }

  /**
   * Sets whether the host name of a TLS server is checked against its certificate. The default is {@code true}.
   * When it is {@code false}, the certificate is still checked against the trust store. Turning it off is meant for
   * tests, and a warning is logged when the client is built.
   *
   * @param hostnameVerification whether host names are verified
   * @return the builder
   */
  public @NonNull B hostnameVerification(final boolean hostnameVerification) {
    this.hostnameVerification = hostnameVerification;
    return this.self();
  }

  /**
   * Trusts any TLS server, without checking its certificate or host name. This is meant for tests, and a warning is
   * logged when the client is built.
   *
   * @return the builder
   */
  public @NonNull B trustAll() {
    this.trustAll = true;
    return this.self();
  }

  /**
   * Sets the cache store. Without a store, nothing is cached.
   *
   * @param cacheStore the cache store
   * @return the builder
   */
  public @NonNull B cacheStore(final @NonNull CacheStore cacheStore) {
    this.cacheStore = Objects.requireNonNull(cacheStore, "cacheStore must not be null");
    return this.self();
  }

  /**
   * Sets the clock used for the cache times. The default is {@link ClockSettings#defaults()}. The clock skew is not
   * used by the cache.
   *
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the builder
   */
  public @NonNull B clockSettings(final @Nullable ClockSettings clockSettings) {
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    return this.self();
  }

  /**
   * Sets the cache mode of all endpoints that have no mode of their own. The default is {@link CacheMode#USE_CACHE}
   * when a cache store is given, and {@link CacheMode#NO_CACHE} otherwise.
   *
   * @param cacheMode the cache mode
   * @return the builder
   */
  public @NonNull B cacheMode(final @NonNull CacheMode cacheMode) {
    this.cacheMode = Objects.requireNonNull(cacheMode, "cacheMode must not be null");
    return this.self();
  }

  /**
   * Sets the cache mode of one endpoint.
   *
   * @param endpoint the endpoint
   * @param cacheMode the cache mode
   * @return the builder
   */
  public @NonNull B cacheMode(final @NonNull FederationEndpoint endpoint, final @NonNull CacheMode cacheMode) {
    this.endpointCacheModes.put(Objects.requireNonNull(endpoint, "endpoint must not be null"),
        Objects.requireNonNull(cacheMode, "cacheMode must not be null"));
    return this.self();
  }

  /**
   * Sets how long a response without {@code exp} is kept: a listing, a trust mark status response without
   * {@code exp}, or historical keys. A trust mark without {@code exp} is not affected; it does not expire. The default
   * is 10 minutes.
   *
   * @param defaultTimeToLive the time
   * @return the builder
   */
  public @NonNull B defaultTimeToLive(final @NonNull Duration defaultTimeToLive) {
    this.defaultTimeToLive = Objects.requireNonNull(defaultTimeToLive, "defaultTimeToLive must not be null");
    return this.self();
  }

  /**
   * Sets how long a JWK Set is kept, at most: one from a {@code jwks_uri} is kept this long, and a signed one until the
   * earlier of its {@code exp} and this time. The default is 1 day.
   *
   * @param jwksTimeToLive the time
   * @return the builder
   */
  public @NonNull B jwksTimeToLive(final @NonNull Duration jwksTimeToLive) {
    this.jwksTimeToLive = Objects.requireNonNull(jwksTimeToLive, "jwksTimeToLive must not be null");
    return this.self();
  }

  /**
   * Sets how long metadata fetched as a JSON document, for example a discovery document, is kept. The default is 1
   * day.
   *
   * @param metadataTimeToLive the time
   * @return the builder
   */
  public @NonNull B metadataTimeToLive(final @NonNull Duration metadataTimeToLive) {
    this.metadataTimeToLive = Objects.requireNonNull(metadataTimeToLive, "metadataTimeToLive must not be null");
    return this.self();
  }

  /**
   * Sets the share of a value's lifetime after which it is refreshed, greater than 0 and at most 1. The default is
   * 0.5.
   *
   * @param refreshFactor the refresh factor
   * @return the builder
   */
  public @NonNull B refreshFactor(final double refreshFactor) {
    this.refreshFactor = refreshFactor;
    return this.self();
  }

  /**
   * Sets how long after a fetch a trust mark without {@code exp} is refreshed. The default is 1 day.
   *
   * @param refreshPeriod the refresh period
   * @return the builder
   */
  public @NonNull B refreshPeriod(final @NonNull Duration refreshPeriod) {
    this.refreshPeriod = Objects.requireNonNull(refreshPeriod, "refreshPeriod must not be null");
    return this.self();
  }

  /**
   * Sets how long after a failed fetch a new fetch is made. It is also the shortest time between two fetches of the
   * same value. The default is 60 seconds.
   *
   * @param retryDelay the retry delay
   * @return the builder
   */
  public @NonNull B retryDelay(final @NonNull Duration retryDelay) {
    this.retryDelay = Objects.requireNonNull(retryDelay, "retryDelay must not be null");
    return this.self();
  }

  /**
   * Sets the listeners, of which the client calls the
   * {@link se.swedenconnect.oidf.base.event.FederationClientListener}s. The default is none.
   *
   * @param listeners the listeners
   * @return the builder
   */
  public @NonNull B listeners(final @NonNull FederationListeners listeners) {
    this.listeners = Objects.requireNonNull(listeners, "listeners must not be null");
    return this.self();
  }

  /**
   * Sets the callback that the client asks when an endpoint accepts or requires client authentication (OpenID
   * Federation 1.0, Section 8.8). The default is {@link ClientAuthenticationCallback#none()}, which never
   * authenticates.
   *
   * @param clientAuthentication the callback
   * @return the builder
   */
  public @NonNull B clientAuthentication(final @NonNull ClientAuthenticationCallback clientAuthentication) {
    this.clientAuthentication = Objects.requireNonNull(clientAuthentication, "clientAuthentication must not be null");
    return this.self();
  }

  /**
   * Gives the client authentication callback.
   *
   * @return the callback, or {@code null} if none is set
   */
  protected @Nullable ClientAuthenticationCallback getClientAuthentication() {
    return this.clientAuthentication;
  }

  /**
   * Gives the listeners.
   *
   * @return the listeners, or {@code null} if none are set
   */
  protected @Nullable FederationListeners getListeners() {
    return this.listeners;
  }

  /**
   * Creates the cache settings.
   *
   * @return the cache settings
   * @throws IllegalStateException if the cache settings are not valid, for example a cache mode without a store
   */
  protected @NonNull CacheSettings createCacheSettings() {
    final CacheMode defaultMode = this.cacheMode != null
        ? this.cacheMode
        : this.cacheStore != null ? CacheMode.USE_CACHE : CacheMode.NO_CACHE;
    final Map<FederationEndpoint, CacheMode> modes = new EnumMap<>(FederationEndpoint.class);
    for (final FederationEndpoint endpoint : FederationEndpoint.values()) {
      modes.put(endpoint, this.endpointCacheModes.getOrDefault(endpoint, defaultMode));
    }
    try {
      return new CacheSettings(this.cacheStore, modes, this.defaultTimeToLive, this.jwksTimeToLive,
          this.metadataTimeToLive, this.refreshFactor, this.refreshPeriod, this.retryDelay, this.clockSettings);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException(e.getMessage(), e);
    }
  }

  /**
   * Gives the connect timeout.
   *
   * @return the connect timeout, the default if not set
   */
  protected @NonNull Duration getConnectTimeout() {
    return this.connectTimeout != null ? this.connectTimeout : DEFAULT_CONNECT_TIMEOUT;
  }

  /**
   * Gives the read timeout.
   *
   * @return the read timeout, the default if not set
   */
  protected @NonNull Duration getReadTimeout() {
    return this.readTimeout != null ? this.readTimeout : DEFAULT_READ_TIMEOUT;
  }

  /**
   * Tells whether the connect timeout was set.
   *
   * @return whether the connect timeout was set
   */
  protected boolean isConnectTimeoutSet() {
    return this.connectTimeout != null;
  }

  /**
   * Gives the trust store that was set.
   *
   * @return the trust store, or {@code null}
   */
  protected @Nullable KeyStore getTrustStore() {
    return this.trustStore;
  }

  /**
   * Tells whether the read timeout was set.
   *
   * @return whether the read timeout was set
   */
  protected boolean isReadTimeoutSet() {
    return this.readTimeout != null;
  }

  /**
   * Gives the {@link SSLContext} that was set.
   *
   * @return the SSL context, or {@code null}
   */
  protected @Nullable SSLContext getSslContext() {
    return this.sslContext;
  }

  /**
   * Tells whether host names are verified.
   *
   * @return whether host names are verified
   */
  @SuppressWarnings("BooleanMethodIsAlwaysInverted")
  protected boolean isHostnameVerification() {
    return this.hostnameVerification;
  }

  /**
   * Tells whether any server is trusted.
   *
   * @return whether any server is trusted
   */
  protected boolean isTrustAll() {
    return this.trustAll;
  }

  /**
   * Tells whether any setting other than the read timeout is set. Used by implementations that accept their own HTTP
   * client, which cannot be combined with these settings.
   *
   * @return whether a connection or TLS setting is set
   */
  protected boolean isConnectionConfigured() {
    return this.connectTimeout != null || this.trustStore != null || this.sslContext != null
        || !this.hostnameVerification || this.trustAll;
  }

  /**
   * Creates the {@link SSLContext} from the TLS settings, and logs a warning if certificates or host names are not
   * checked.
   *
   * @param hostnameCheckInTrustManager whether the HTTP library leaves the host name check to the trust manager, as
   *     {@code java.net.http} does; if so, turning off host name verification gives a trust manager that does not
   *     check it
   * @return the SSL context, or {@code null} if the default can be used
   * @throws IllegalStateException if settings that cannot be combined are set, or the context cannot be created
   */
  protected @Nullable SSLContext createSslContext(final boolean hostnameCheckInTrustManager) {
    if (this.trustAll) {
      if (this.trustStore != null || this.sslContext != null) {
        throw new IllegalStateException("A trust store or an SSLContext cannot be combined with trust all");
      }
      log.warn("TLS server certificates and host names are not checked; this is only for tests");
      return TlsTrustManagers.sslContext(TlsTrustManagers.trustAll());
    }
    if (!this.hostnameVerification) {
      log.warn("TLS server host names are not checked; this is only for tests");
    }
    if (this.sslContext != null) {
      if (this.trustStore != null) {
        throw new IllegalStateException("A trust store cannot be combined with an SSLContext");
      }
      return this.sslContext;
    }
    final boolean skipHostname = !this.hostnameVerification && hostnameCheckInTrustManager;
    if (this.trustStore == null && !skipHostname) {
      return null;
    }
    final X509TrustManager trustManager = TlsTrustManagers.forTrustStore(this.trustStore);
    return TlsTrustManagers.sslContext(
        skipHostname ? TlsTrustManagers.withoutHostnameCheck(trustManager) : trustManager);
  }

  /**
   * Checks that a timeout is positive.
   *
   * @param timeout the timeout
   * @param name the name of the timeout, for messages
   * @return the timeout
   * @throws IllegalArgumentException if the timeout is not positive
   */
  private static @NonNull Duration checkTimeout(final @NonNull Duration timeout, final @NonNull String name) {
    if (!Objects.requireNonNull(timeout, name + " must not be null").isPositive()) {
      throw new IllegalArgumentException(name + " must be positive");
    }
    return timeout;
  }

}
