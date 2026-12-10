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

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.cache.CacheEntryMetadata;
import se.swedenconnect.oidf.base.cache.CacheStore;
import se.swedenconnect.oidf.base.cache.CachedValue;
import se.swedenconnect.oidf.base.cache.FederationFetchCache;
import se.swedenconnect.oidf.base.client.auth.ClientAuthentication;
import se.swedenconnect.oidf.base.client.auth.ClientAuthenticationCallback;
import se.swedenconnect.oidf.base.client.auth.ClientAuthenticationRequest;
import se.swedenconnect.oidf.base.event.EntityKeysChangedEvent;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.event.StaleValueUsedEvent;
import se.swedenconnect.oidf.base.model.AbstractFederationJwt;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.HistoricalKeysJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutionException;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/**
 * Base class for {@link FederationClient} implementations, holding all logic except the HTTP calls.
 * <p>
 * The class builds the request URLs, sends the requests through {@link #get(URI, FederationEndpoint, EntityID)} and
 * {@link #postForm(URI, String, Map, FederationEndpoint, EntityID)}, and parses the responses into the statement types.
 * Failures are reported as a {@link FederationFetchException} with a {@link FetchError}:
 * </p>
 * <ul>
 * <li>{@link FetchError.Type#HTTP_STATUS} for a status other than 200, with the {@code error} and
 * {@code error_description} of an error response (OpenID Federation 1.0, Section 8.9) in the message,</li>
 * <li>{@link FetchError.Type#TIMEOUT} and {@link FetchError.Type#CONNECTION_ERROR} for an {@link IOException} from
 * the HTTP call,</li>
 * <li>{@link FetchError.Type#INVALID_RESPONSE} for an empty response, a statement that cannot be parsed or has the
 * wrong {@code typ}, a listing that is not a JSON array of entity identifiers, or an Entity Configuration of another
 * entity.</li>
 * </ul>
 * <p>
 * A response with a {@code Content-Type} other than the one given by the specification is used anyway, and a warning
 * is logged.
 * </p>
 * <p>
 * With a cache store in the {@link CacheSettings}, responses are cached under the URL of their request, according to
 * the {@link CacheMode} of the endpoint or the one given by {@link #withCacheMode(CacheMode)}. A trust mark status
 * response is cached under the endpoint, the subject and the trust mark type. Values are refreshed before they expire,
 * a failed fetch is not repeated for the same entry until the retry delay has passed, and simultaneous calls for the
 * same entry share one fetch. See {@link CacheSettings} for the times.
 * </p>
 *
 * @author Martin Lindström
 */
public abstract class AbstractFederationClient implements FederationClient, JwksFetcher, MetadataFetcher {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(AbstractFederationClient.class);

  /** The path of the Entity Configuration under the entity identifier. */
  public static final String WELL_KNOWN_PATH = "/.well-known/openid-federation";

  /** The prefix of an {@code ec_location} data URL. */
  private static final String DATA_URL_PREFIX = "data:application/entity-statement+jwt,";

  /** The content type of Entity Statements. */
  private static final String ENTITY_STATEMENT_CONTENT_TYPE = "application/entity-statement+jwt";

  /** The content type of trust marks. */
  private static final String TRUST_MARK_CONTENT_TYPE = "application/trust-mark+jwt";

  /** The content type of trust mark status responses. */
  private static final String TRUST_MARK_STATUS_CONTENT_TYPE = "application/trust-mark-status-response+jwt";

  /** The content type of resolve responses. */
  private static final String RESOLVE_RESPONSE_CONTENT_TYPE = "application/resolve-response+jwt";

  /** The content type of historical keys responses. */
  private static final String JWK_SET_CONTENT_TYPE = "application/jwk-set+jwt";

  /** The content type of listings. */
  private static final String JSON_CONTENT_TYPE = "application/json";

  /** The content type of a JWK Set (RFC 7517, Section 8.5.1). */
  private static final String JWK_SET_JSON_CONTENT_TYPE = "application/jwk-set+json";

  /** The suffix of the metadata parameters that list the authentication methods of an endpoint. */
  private static final String AUTH_METHODS = "_auth_methods";

  /** The metadata parameter that lists the signing algorithms for {@code private_key_jwt}. */
  private static final String SIGNING_ALGORITHMS = "endpoint_auth_signing_alg_values_supported";

  /** The authentication method that means no authentication. */
  private static final String NONE = "none";

  /** The error code of an answer that the subject is not known. */
  private static final String NOT_FOUND = "not_found";

  /** The HTTP status of an answer that the subject is not known. */
  private static final int NOT_FOUND_STATUS = 404;

  /**
   * The response of an HTTP call.
   *
   * @param status the HTTP status code
   * @param contentType the {@code Content-Type} header, or {@code null} if there is none
   * @param body the response body, or {@code null} if there is none
   */
  public record HttpResult(int status, @Nullable String contentType, @Nullable String body) {
  }

  /**
   * Parses a response body.
   *
   * @param <T> the type of the result
   */
  @FunctionalInterface
  private interface BodyParser<T> {

    /**
     * Parses the body.
     *
     * @param body the body
     * @return the result
     * @throws FederationValidationException if the body is not valid
     */
    @NonNull T parse(@NonNull String body) throws FederationValidationException;
  }

  /**
   * The caches for each type of value, all in the same store.
   *
   * @param entityConfigurations the cache for Entity Configurations
   * @param subordinateStatements the cache for Subordinate Statements
   * @param trustMarks the cache for trust marks
   * @param trustMarkStatusResponses the cache for trust mark status responses
   * @param resolveResponses the cache for resolve responses
   * @param entityIdLists the cache for listings
   * @param historicalKeys the cache for historical keys responses
   * @param jwkSets the cache for JWK Sets
   * @param signedJwkSets the cache for signed JWK Sets
   * @param metadata the cache for metadata fetched as a JSON document
   */
  private record Caches(@NonNull FederationFetchCache<EntityConfigurationJwt> entityConfigurations,
      @NonNull FederationFetchCache<SubordinateStatementJwt> subordinateStatements,
      @NonNull FederationFetchCache<TrustMarkJwt> trustMarks,
      @NonNull FederationFetchCache<TrustMarkStatusResponseJwt> trustMarkStatusResponses,
      @NonNull FederationFetchCache<ResolveResponseJwt> resolveResponses,
      @NonNull FederationFetchCache<List<EntityID>> entityIdLists,
      @NonNull FederationFetchCache<HistoricalKeysJwt> historicalKeys,
      @NonNull FederationFetchCache<JWKSet> jwkSets,
      @NonNull FederationFetchCache<SignedJwksJwt> signedJwkSets,
      @NonNull FederationFetchCache<Map<String, Object>> metadata) {

    /**
     * Creates the caches.
     *
     * @param store the cache store
     * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
     */
    Caches(final @NonNull CacheStore store, final @Nullable ClockSettings clockSettings) {
      this(FederationFetchCache.entityConfigurations(store, clockSettings),
          FederationFetchCache.subordinateStatements(store, clockSettings),
          FederationFetchCache.trustMarks(store, clockSettings),
          FederationFetchCache.trustMarkStatusResponses(store, clockSettings),
          FederationFetchCache.resolveResponses(store, clockSettings),
          FederationFetchCache.entityIdLists(store, clockSettings),
          FederationFetchCache.historicalKeys(store, clockSettings),
          FederationFetchCache.jwkSets(store, clockSettings),
          FederationFetchCache.signedJwkSets(store, clockSettings),
          FederationFetchCache.metadata(store, clockSettings));
    }
  }

  /** The cache settings. */
  private final CacheSettings cacheSettings;

  /** The caches, or {@code null} if there is no cache store. */
  private final @Nullable Caches caches;

  /** The fetches in progress, by cache key. */
  private final ConcurrentMap<String, CompletableFuture<Object>> fetches;

  /** The listeners. */
  private final FederationListeners listeners;

  /** The client authentication callback. */
  private final ClientAuthenticationCallback authentication;

  /**
   * Constructor for a client without caching.
   */
  protected AbstractFederationClient() {
    this(CacheSettings.none());
  }

  /**
   * Constructor.
   *
   * @param cacheSettings the cache settings
   */
  protected AbstractFederationClient(final @NonNull CacheSettings cacheSettings) {
    this(cacheSettings, null);
  }

  /**
   * Constructor.
   *
   * @param cacheSettings the cache settings
   * @param listeners the listeners, of which the client calls the {@link FederationClientListener}s, or {@code null}
   *     for none
   */
  protected AbstractFederationClient(final @NonNull CacheSettings cacheSettings,
      final @Nullable FederationListeners listeners) {
    this(cacheSettings, listeners, null);
  }

  /**
   * Constructor.
   *
   * @param cacheSettings the cache settings
   * @param listeners the listeners, of which the client calls the {@link FederationClientListener}s, or {@code null}
   *     for none
   * @param authentication the callback asked when an endpoint accepts or requires client authentication, or
   *     {@code null} for {@link ClientAuthenticationCallback#none()}
   */
  protected AbstractFederationClient(final @NonNull CacheSettings cacheSettings,
      final @Nullable FederationListeners listeners, final @Nullable ClientAuthenticationCallback authentication) {
    this.authentication = authentication != null ? authentication : ClientAuthenticationCallback.none();
    this.cacheSettings = Objects.requireNonNull(cacheSettings, "cacheSettings must not be null");
    this.caches = cacheSettings.store() != null
        ? new Caches(cacheSettings.store(), cacheSettings.clockSettings())
        : null;
    this.listeners = listeners != null ? listeners : new FederationListeners();
    this.fetches = new ConcurrentHashMap<>();
  }

  /**
   * Constructor for a client that shares the cache, the listeners and the fetches in progress of another client, but
   * authenticates with another callback.
   *
   * @param source the client to share with
   * @param authentication the callback
   */
  private AbstractFederationClient(final @NonNull AbstractFederationClient source,
      final @NonNull ClientAuthenticationCallback authentication) {
    this.authentication = Objects.requireNonNull(authentication, "authentication must not be null");
    this.cacheSettings = source.cacheSettings;
    this.caches = source.caches;
    this.listeners = source.listeners;
    this.fetches = source.fetches;
  }

  /**
   * Sends a GET request.
   * <p>
   * The endpoint and the entity are given for logging and metrics, and do not change the request. An implementation
   * may ignore them.
   * </p>
   *
   * @param uri the URL, with any query parameters
   * @param endpoint the endpoint that is called
   * @param entityId the entity that publishes the endpoint, or {@code null} if it is not known
   * @return the response
   * @throws IOException if the request fails; a timeout is told by an {@link HttpTimeoutException} or
   *     {@link SocketTimeoutException}, also as a cause
   */
  protected abstract @NonNull HttpResult get(final @NonNull URI uri, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException;

  /**
   * Sends a POST request with a body of the type {@code application/x-www-form-urlencoded}, and any extra headers. The
   * form is already encoded, and is sent as it is. The headers are those of a client authentication, for example
   * {@code Authorization}, and are empty for other requests.
   * <p>
   * The endpoint and the entity are given for logging and metrics, and do not change the request. An implementation
   * may ignore them.
   * </p>
   *
   * @param uri the URL
   * @param encodedForm the form parameters, encoded as {@code application/x-www-form-urlencoded}
   * @param headers the extra headers, which may be empty
   * @param endpoint the endpoint that is called
   * @param entityId the entity that publishes the endpoint, or {@code null} if it is not known
   * @return the response
   * @throws IOException if the request fails; a timeout is told by an {@link HttpTimeoutException} or
   *     {@link SocketTimeoutException}, also as a cause
   */
  protected abstract @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
      final @NonNull Map<String, String> headers, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException;

  /** {@inheritDoc} */
  @Override
  public @NonNull EntityConfigurationJwt entityConfiguration(final @NonNull EntityID entityId,
      final @Nullable String ecLocation) throws FederationFetchException {
    return this.entityConfiguration(entityId, ecLocation, null);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull SubordinateStatementJwt fetch(final @NonNull URI endpoint, final @NonNull EntityID subject)
      throws FederationFetchException {
    return this.fetch(endpoint, subject, null, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * The superior's Entity Configuration is taken from the cache if the client has a cache store, whatever the cache
   * mode of the call.
   * </p>
   */
  @Override
  public @NonNull SubordinateStatementJwt fetch(final @NonNull EntityID superior, final @NonNull EntityID subject)
      throws FederationFetchException {
    return this.fetch(this.lookupEntityConfiguration(superior), subject);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull SubordinateStatementJwt fetch(final @NonNull EntityConfigurationJwt superior,
      final @NonNull EntityID subject) throws FederationFetchException {
    return this.fetch(superior, subject, null);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull List<EntityID> subordinateListing(final @NonNull URI endpoint,
      final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
    return this.subordinateListing(endpoint, filter, null, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * The Entity Configuration is taken from the cache if the client has a cache store, whatever the cache mode of the
   * call.
   * </p>
   */
  @Override
  public @NonNull List<EntityID> subordinateListing(final @NonNull EntityID entityId,
      final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
    return this.subordinateListing(this.lookupEntityConfiguration(entityId), filter);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull List<EntityID> subordinateListing(final @NonNull EntityConfigurationJwt entityConfiguration,
      final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
    return this.subordinateListing(FederationEndpoint.SUBORDINATE_LISTING.getEndpointUri(entityConfiguration), filter,
        null, entityConfiguration);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull TrustMarkJwt trustMark(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @NonNull EntityID subject) throws FederationFetchException {
    return this.trustMark(endpoint, trustMarkType, subject, null, null);
  }


  /**
   * {@inheritDoc}
   * <p>
   * The issuer's Entity Configuration is taken from the cache if the client has a cache store, whatever the cache
   * mode of the call.
   * </p>
   */
  @Override
  public @NonNull TrustMarkJwt trustMark(final @NonNull EntityID issuer, final @NonNull String trustMarkType,
      final @NonNull EntityID subject) throws FederationFetchException {
    return this.trustMark(this.lookupEntityConfiguration(issuer), trustMarkType, subject);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull TrustMarkJwt trustMark(final @NonNull EntityConfigurationJwt issuer,
      final @NonNull String trustMarkType, final @NonNull EntityID subject) throws FederationFetchException {
    return this.trustMark(issuer, trustMarkType, subject, null);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull List<EntityID> trustMarkedListing(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @Nullable EntityID subject) throws FederationFetchException {
    return this.trustMarkedListing(endpoint, trustMarkType, subject, null, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * The issuer's Entity Configuration is taken from the cache if the client has a cache store, whatever the cache
   * mode of the call.
   * </p>
   */
  @Override
  public @NonNull List<EntityID> trustMarkedListing(final @NonNull EntityID issuer,
      final @NonNull String trustMarkType, final @Nullable EntityID subject) throws FederationFetchException {
    return this.trustMarkedListing(this.lookupEntityConfiguration(issuer), trustMarkType, subject);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull List<EntityID> trustMarkedListing(final @NonNull EntityConfigurationJwt issuer,
      final @NonNull String trustMarkType, final @Nullable EntityID subject) throws FederationFetchException {
    return this.trustMarkedListing(FederationEndpoint.TRUST_MARKED_LISTING.getEndpointUri(issuer), trustMarkType,
        subject, null, issuer);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull URI endpoint,
      final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
    return this.trustMarkStatus(endpoint, trustMark, null, null);
  }


  /**
   * {@inheritDoc}
   * <p>
   * The issuer's Entity Configuration is taken from the cache if the client has a cache store, whatever the cache
   * mode of the call.
   * </p>
   */
  @Override
  public @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull TrustMarkJwt trustMark)
      throws FederationFetchException {
    return this.trustMarkStatus(this.lookupEntityConfiguration(trustMark.getIssuer()), trustMark);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull EntityConfigurationJwt issuer,
      final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
    return this.trustMarkStatus(issuer, trustMark, null);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull ResolveResponseJwt resolve(final @NonNull URI endpoint, final @NonNull EntityID subject,
      final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes)
      throws FederationFetchException {
    return this.resolve(endpoint, subject, trustAnchors, entityTypes, null, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * The resolver's Entity Configuration is taken from the cache if the client has a cache store, whatever the cache
   * mode of the call.
   * </p>
   */
  @Override
  public @NonNull ResolveResponseJwt resolve(final @NonNull EntityID resolver, final @NonNull EntityID subject,
      final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes)
      throws FederationFetchException {
    return this.resolve(this.lookupEntityConfiguration(resolver), subject, trustAnchors, entityTypes);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull ResolveResponseJwt resolve(final @NonNull EntityConfigurationJwt resolver,
      final @NonNull EntityID subject, final @NonNull List<EntityID> trustAnchors,
      final @NonNull List<EntityType> entityTypes) throws FederationFetchException {
    return this.resolve(FederationEndpoint.RESOLVE.getEndpointUri(resolver), subject, trustAnchors, entityTypes,
        null, resolver);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull HistoricalKeysJwt historicalKeys(final @NonNull URI endpoint) throws FederationFetchException {
    return this.historicalKeys(endpoint, null, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * The entity's Entity Configuration is taken from the cache if the client has a cache store, whatever the cache
   * mode of the call.
   * </p>
   */
  @Override
  public @NonNull HistoricalKeysJwt historicalKeys(final @NonNull EntityID entityId) throws FederationFetchException {
    return this.historicalKeys(this.lookupEntityConfiguration(entityId));
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull HistoricalKeysJwt historicalKeys(final @NonNull EntityConfigurationJwt entityConfiguration)
      throws FederationFetchException {
    return this.historicalKeys(entityConfiguration, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * The response must be a JWK Set of public keys. It is cached for {@link CacheSettings#jwksTimeToLive()}.
   * </p>
   */
  @Override
  public @NonNull JWKSet jwks(final @NonNull URI jwksUri, final @Nullable CacheMode cacheMode)
      throws FederationFetchException {
    final URI uri = checkEndpoint(jwksUri);
    return this.cached(new Service(FederationEndpoint.JWKS_URI, uri, null), cacheMode, uri.toString(),
        Caches::jwkSets,
        () -> this.parse(uri, this.call(uri, () -> this.get(uri, FederationEndpoint.JWKS_URI, null),
                JSON_CONTENT_TYPE, JWK_SET_JSON_CONTENT_TYPE),
            AbstractFederationClient::parsePublicJwkSet),
        value -> this.jwksExpirationTime(null), cached -> true, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * It is cached until the earlier of its {@code exp} and {@link CacheSettings#jwksTimeToLive()}.
   * </p>
   */
  @Override
  public @NonNull SignedJwksJwt signedJwks(final @NonNull URI signedJwksUri, final @Nullable CacheMode cacheMode)
      throws FederationFetchException {
    final URI uri = checkEndpoint(signedJwksUri);
    return this.cached(new Service(FederationEndpoint.SIGNED_JWKS_URI, uri, null), cacheMode, uri.toString(),
        Caches::signedJwkSets,
        () -> this.parse(uri,
            this.call(uri, () -> this.get(uri, FederationEndpoint.SIGNED_JWKS_URI, null), JWK_SET_CONTENT_TYPE),
            SignedJwksJwt::parse),
        value -> this.jwksExpirationTime(value.getExpirationTime()), cached -> true, null);
  }

  /**
   * {@inheritDoc}
   * <p>
   * The response must be a JSON object. It is cached for {@link CacheSettings#metadataTimeToLive()}.
   * </p>
   */
  @Override
  public @NonNull Map<String, Object> metadata(final @NonNull URI uri, final @Nullable CacheMode cacheMode)
      throws FederationFetchException {
    final URI checked = checkEndpoint(uri);
    return this.cached(new Service(FederationEndpoint.METADATA_URI, checked, null), cacheMode, checked.toString(),
        Caches::metadata,
        () -> this.parse(checked,
            this.call(checked, () -> this.get(checked, FederationEndpoint.METADATA_URI, null), JSON_CONTENT_TYPE),
            AbstractFederationClient::parseJsonObject),
        value -> this.cacheSettings.clockSettings().now().plus(this.cacheSettings.metadataTimeToLive()),
        cached -> true, null);
  }

  /**
   * {@inheritDoc}
   *
   * @throws IllegalStateException if the mode uses the cache and the client has no cache store
   */
  @Override
  public @NonNull FederationClient withCacheMode(final @NonNull CacheMode cacheMode) {
    Objects.requireNonNull(cacheMode, "cacheMode must not be null");
    if (cacheMode != CacheMode.NO_CACHE && this.caches == null) {
      throw new IllegalStateException("Cache mode %s requires a cache store".formatted(cacheMode));
    }
    return new CacheModeClient(cacheMode);
  }

  /**
   * {@inheritDoc}
   * <p>
   * The new client sends its requests through this client's HTTP methods.
   * </p>
   */
  @Override
  public @NonNull FederationClient withClientAuthentication(
      final @NonNull ClientAuthenticationCallback authentication) {
    final AbstractFederationClient http = this;
    return new AbstractFederationClient(this, authentication) {

      @Override
      protected @NonNull HttpResult get(final @NonNull URI uri, final @NonNull FederationEndpoint endpoint,
          final @Nullable EntityID entityId) throws IOException {
        return http.get(uri, endpoint, entityId);
      }

      @Override
      protected @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
          final @NonNull Map<String, String> headers, final @NonNull FederationEndpoint endpoint,
          final @Nullable EntityID entityId) throws IOException {
        return http.postForm(uri, encodedForm, headers, endpoint, entityId);
      }
    };
  }

  /**
   * Gets the Entity Configuration of an entity whose endpoint a shortcut method calls. It is taken from the cache
   * ({@link CacheMode#USE_CACHE}) if the client has a cache store, and fetched otherwise.
   *
   * @param entityId the entity identifier
   * @return the Entity Configuration
   * @throws FederationFetchException if the Entity Configuration cannot be obtained
   */
  private @NonNull EntityConfigurationJwt lookupEntityConfiguration(final @NonNull EntityID entityId)
      throws FederationFetchException {
    return this.entityConfiguration(entityId, null, this.caches != null ? CacheMode.USE_CACHE : CacheMode.NO_CACHE);
  }

  /**
   * Gets an Entity Configuration. A data URL is read without the cache.
   *
   * @param entityId the entity identifier
   * @param ecLocation the {@code ec_location}, or {@code null}
   * @param cacheMode the cache mode, or {@code null} for the default of the endpoint
   * @return the Entity Configuration
   * @throws FederationFetchException if the Entity Configuration cannot be obtained
   */
  private @NonNull EntityConfigurationJwt entityConfiguration(final @NonNull EntityID entityId,
      final @Nullable String ecLocation, final @Nullable CacheMode cacheMode) throws FederationFetchException {
    checkEntityId(entityId, "entityId");
    if (ecLocation != null && ecLocation.regionMatches(true, 0, DATA_URL_PREFIX, 0, DATA_URL_PREFIX.length())) {
      log.debug("Reading the Entity Configuration of '{}' from an ec_location data URL", entityId);
      return checkEntityConfiguration(entityId, this.parse("ec_location data URL",
          ecLocation.substring(DATA_URL_PREFIX.length()), EntityConfigurationJwt::parse));
    }
    final URI uri = ecLocation == null ? wellKnownUri(entityId) : ecLocationUri(ecLocation);
    final EntityConfigurationJwt entityConfiguration = this.cached(
        new Service(FederationEndpoint.ENTITY_CONFIGURATION, uri, entityId), cacheMode, uri.toString(),
        Caches::entityConfigurations,
        () -> checkEntityConfiguration(entityId, this.parse(uri,
            this.call(uri, () -> this.get(uri, FederationEndpoint.ENTITY_CONFIGURATION, entityId),
                ENTITY_STATEMENT_CONTENT_TYPE), EntityConfigurationJwt::parse)),
        AbstractFederationJwt::getExpirationTime,
        cached -> entityId.equals(cached.getIssuer()) && entityId.equals(cached.getSubject()),
        this::keysReplaced);
    return checkEntityConfiguration(entityId, entityConfiguration);
  }

  /**
   * Fetches a Subordinate Statement.
   *
   * @param endpoint the fetch endpoint
   * @param subject the entity the statement is about
   * @param cacheMode the cache mode, or {@code null} for the default of the endpoint
   * @return the Subordinate Statement
   * @throws FederationFetchException if the statement cannot be fetched
   */
  private @NonNull SubordinateStatementJwt fetch(final @NonNull URI endpoint, final @NonNull EntityID subject,
      final @Nullable CacheMode cacheMode, final @Nullable EntityConfigurationJwt superior)
      throws FederationFetchException {
    checkEntityId(subject, "subject");
    final RequestParameters parameters = new RequestParameters().add("sub", subject.getValue());
    final Service service = service(FederationEndpoint.FETCH, endpoint, parameters, false, superior);
    final URI uri = service.uri();
    return this.cached(service, cacheMode, uri.toString(), Caches::subordinateStatements,
        () -> checkSubject(uri, subject, this.parse(uri,
            this.request(service, ENTITY_STATEMENT_CONTENT_TYPE), SubordinateStatementJwt::parse)),
        AbstractFederationJwt::getExpirationTime, cached -> subject.equals(cached.getSubject()), null);
  }

  /**
   * Fetches a Subordinate Statement from the fetch endpoint of a superior.
   *
   * @param superior the Entity Configuration of the superior
   * @param subject the entity the statement is about
   * @param cacheMode the cache mode, or {@code null} for the configured mode
   * @return the Subordinate Statement
   * @throws FederationFetchException if the statement cannot be fetched, or is not issued by the superior
   */
  private @NonNull SubordinateStatementJwt fetch(final @NonNull EntityConfigurationJwt superior,
      final @NonNull EntityID subject, final @Nullable CacheMode cacheMode) throws FederationFetchException {
    return FederationClientChecks.checkSubordinateIssuer(superior,
        this.fetch(FederationEndpoint.FETCH.getEndpointUri(superior), subject, cacheMode, superior));
  }

  /**
   * Lists the immediate subordinates.
   *
   * @param endpoint the subordinate listing endpoint
   * @param filter the filter parameters
   * @param cacheMode the cache mode, or {@code null} for the default of the endpoint
   * @return the entity identifiers of the subordinates
   * @throws FederationFetchException if the listing cannot be fetched
   */
  private @NonNull List<EntityID> subordinateListing(final @NonNull URI endpoint,
      final @NonNull SubordinateListingFilter filter, final @Nullable CacheMode cacheMode,
      final @Nullable EntityConfigurationJwt entityConfiguration) throws FederationFetchException {
    final Service service = service(FederationEndpoint.SUBORDINATE_LISTING, endpoint,
        listingParameters(Objects.requireNonNull(filter, "filter must not be null")), false, entityConfiguration);
    final URI uri = service.uri();
    return this.cached(service, cacheMode, uri.toString(), Caches::entityIdLists,
        () -> this.parse(uri, this.request(service, JSON_CONTENT_TYPE), EntityIdentifierUtils::parseList),
        value -> this.defaultExpirationTime(), cached -> true, null);
  }

  /**
   * Gives the query parameters of a subordinate listing request.
   *
   * @param filter the filter
   * @return the request parameters
   */
  private static @NonNull RequestParameters listingParameters(final @NonNull SubordinateListingFilter filter) {
    final RequestParameters parameters = new RequestParameters();
    for (final EntityType entityType : filter.entityTypes()) {
      parameters.add("entity_type", entityType.getValue());
    }
    if (filter.trustMarked() != null) {
      parameters.add("trust_marked", filter.trustMarked().toString());
    }
    if (filter.trustMarkType() != null) {
      parameters.add("trust_mark_type", filter.trustMarkType());
    }
    if (filter.intermediate() != null) {
      parameters.add("intermediate", filter.intermediate().toString());
    }
    return parameters;
  }

  /**
   * Gets a trust mark. A trust mark without {@code exp} is cached without expiration time.
   *
   * @param endpoint the trust mark endpoint
   * @param trustMarkType the trust mark type
   * @param subject the entity the trust mark is issued to
   * @param cacheMode the cache mode, or {@code null} for the default of the endpoint
   * @return the trust mark
   * @throws FederationFetchException if the trust mark cannot be fetched
   */
  private @NonNull TrustMarkJwt trustMark(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @NonNull EntityID subject, final @Nullable CacheMode cacheMode,
      final @Nullable EntityConfigurationJwt issuer) throws FederationFetchException {
    Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    checkEntityId(subject, "subject");
    final Service service = service(FederationEndpoint.TRUST_MARK, endpoint,
        new RequestParameters().add("trust_mark_type", trustMarkType).add("sub", subject.getValue()), false, issuer);
    final URI uri = service.uri();
    return this.cached(service, cacheMode, uri.toString(), Caches::trustMarks,
        () -> checkTrustMark(uri, trustMarkType, subject,
            this.parse(uri, this.request(service, TRUST_MARK_CONTENT_TYPE), TrustMarkJwt::parse)),
        AbstractFederationJwt::getExpirationTime,
        cached -> subject.equals(cached.getSubject()) && trustMarkType.equals(cached.getTrustMarkType()), null);
  }

  /**
   * Fetches a trust mark from the trust mark endpoint of an issuer.
   *
   * @param issuer the Entity Configuration of the issuer
   * @param trustMarkType the trust mark type
   * @param subject the entity the trust mark is issued to
   * @param cacheMode the cache mode, or {@code null} for the configured mode
   * @return the trust mark
   * @throws FederationFetchException if the trust mark cannot be fetched, or is not issued by the issuer
   */
  private @NonNull TrustMarkJwt trustMark(final @NonNull EntityConfigurationJwt issuer,
      final @NonNull String trustMarkType, final @NonNull EntityID subject, final @Nullable CacheMode cacheMode)
      throws FederationFetchException {
    return FederationClientChecks.checkTrustMarkIssuer(issuer, this.trustMark(
        FederationEndpoint.TRUST_MARK.getEndpointUri(issuer), trustMarkType, subject, cacheMode, issuer));
  }

  /**
   * Lists the entities that hold a trust mark.
   *
   * @param endpoint the trust marked entities listing endpoint
   * @param trustMarkType the trust mark type
   * @param subject an entity to limit the listing to, or {@code null}
   * @param cacheMode the cache mode, or {@code null} for the default of the endpoint
   * @return the entity identifiers of the entities holding the trust mark
   * @throws FederationFetchException if the listing cannot be fetched
   */
  private @NonNull List<EntityID> trustMarkedListing(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @Nullable EntityID subject, final @Nullable CacheMode cacheMode,
      final @Nullable EntityConfigurationJwt issuer) throws FederationFetchException {
    Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    final RequestParameters parameters = new RequestParameters().add("trust_mark_type", trustMarkType);
    if (subject != null) {
      checkEntityId(subject, "subject");
      parameters.add("sub", subject.getValue());
    }
    final Service service = service(FederationEndpoint.TRUST_MARKED_LISTING, endpoint, parameters, false, issuer);
    final URI uri = service.uri();
    return this.cached(service, cacheMode, uri.toString(), Caches::entityIdLists,
        () -> this.parse(uri, this.request(service, JSON_CONTENT_TYPE), EntityIdentifierUtils::parseList),
        value -> this.defaultExpirationTime(), cached -> true, null);
  }

  /**
   * Gets the status of a trust mark. The response is cached under the endpoint, the subject and the trust mark type,
   * so a new trust mark of the same type replaces the entry. A cached response is only used if it is about the given
   * trust mark.
   *
   * @param endpoint the trust mark status endpoint
   * @param trustMark the trust mark
   * @param cacheMode the cache mode, or {@code null} for the default of the endpoint
   * @return the trust mark status response
   * @throws FederationFetchException if the status cannot be fetched
   */
  private @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull URI endpoint,
      final @NonNull TrustMarkJwt trustMark, final @Nullable CacheMode cacheMode,
      final @Nullable EntityConfigurationJwt issuer) throws FederationFetchException {
    Objects.requireNonNull(trustMark, "trustMark must not be null");
    final String key = withQuery(endpoint, new RequestParameters()
        .add("sub", trustMark.getSubject().getValue())
        .add("trust_mark_type", trustMark.getTrustMarkType())).toString();
    final Service service = service(FederationEndpoint.TRUST_MARK_STATUS, endpoint,
        new RequestParameters().add("trust_mark", trustMark.serialize()), true, issuer);
    final URI uri = service.uri();
    return this.cached(service, cacheMode, key, Caches::trustMarkStatusResponses,
        () -> this.parse(uri, this.request(service, TRUST_MARK_STATUS_CONTENT_TYPE), TrustMarkStatusResponseJwt::parse),
        value -> value.getExpirationTime() != null ? value.getExpirationTime() : this.defaultExpirationTime(),
        cached -> cached.getTrustMark().serialize().equals(trustMark.serialize()), null);
  }

  /**
   * Gets the status of a trust mark from the status endpoint of its issuer.
   *
   * @param issuer the Entity Configuration of the issuer
   * @param trustMark the trust mark
   * @param cacheMode the cache mode, or {@code null} for the configured mode
   * @return the trust mark status response
   * @throws FederationFetchException if the status cannot be fetched
   * @throws IllegalArgumentException if the Entity Configuration is not that of the issuer of the trust mark
   */
  private @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull EntityConfigurationJwt issuer,
      final @NonNull TrustMarkJwt trustMark, final @Nullable CacheMode cacheMode) throws FederationFetchException {
    FederationClientChecks.checkStatusIssuer(issuer, trustMark);
    return this.trustMarkStatus(FederationEndpoint.TRUST_MARK_STATUS.getEndpointUri(issuer), trustMark, cacheMode,
        issuer);
  }

  /**
   * Resolves an entity.
   *
   * @param endpoint the resolve endpoint
   * @param subject the entity to resolve
   * @param trustAnchors the Trust Anchors to resolve against
   * @param entityTypes the Entity Types to resolve metadata for
   * @param cacheMode the cache mode, or {@code null} for the default of the endpoint
   * @return the resolve response
   * @throws FederationFetchException if the entity cannot be resolved
   */
  private @NonNull ResolveResponseJwt resolve(final @NonNull URI endpoint, final @NonNull EntityID subject,
      final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes,
      final @Nullable CacheMode cacheMode, final @Nullable EntityConfigurationJwt resolver)
      throws FederationFetchException {
    checkEntityId(subject, "subject");
    if (Objects.requireNonNull(trustAnchors, "trustAnchors must not be null").isEmpty()) {
      throw new IllegalArgumentException("At least one Trust Anchor is required");
    }
    final RequestParameters parameters = new RequestParameters().add("sub", subject.getValue());
    for (final EntityID trustAnchor : trustAnchors) {
      checkEntityId(trustAnchor, "trustAnchors");
      parameters.add("trust_anchor", trustAnchor.getValue());
    }
    for (final EntityType entityType : Objects.requireNonNull(entityTypes, "entityTypes must not be null")) {
      parameters.add("entity_type", entityType.getValue());
    }
    final Service service = service(FederationEndpoint.RESOLVE, endpoint, parameters, false, resolver);
    final URI uri = service.uri();
    return this.cached(service, cacheMode, uri.toString(), Caches::resolveResponses,
        () -> checkResolveSubject(uri, subject, this.parse(uri,
            this.request(service, RESOLVE_RESPONSE_CONTENT_TYPE), ResolveResponseJwt::parse)),
        AbstractFederationJwt::getExpirationTime, cached -> subject.equals(cached.getSubject()), null);
  }

  /**
   * Gets historical keys.
   *
   * @param endpoint the historical keys endpoint
   * @param cacheMode the cache mode, or {@code null} for the default of the endpoint
   * @return the historical keys response
   * @throws FederationFetchException if the keys cannot be fetched
   */
  private @NonNull HistoricalKeysJwt historicalKeys(final @NonNull URI endpoint, final @Nullable CacheMode cacheMode,
      final @Nullable EntityConfigurationJwt entityConfiguration) throws FederationFetchException {
    final Service service = service(FederationEndpoint.HISTORICAL_KEYS, checkEndpoint(endpoint),
        new RequestParameters(), false, entityConfiguration);
    final URI uri = service.uri();
    return this.cached(service, cacheMode, uri.toString(), Caches::historicalKeys,
        () -> this.parse(uri, this.request(service, JWK_SET_CONTENT_TYPE), HistoricalKeysJwt::parse),
        value -> this.defaultExpirationTime(), cached -> true, null);
  }

  /**
   * Gets the historical keys of an entity from its historical keys endpoint.
   *
   * @param entityConfiguration the Entity Configuration of the entity
   * @param cacheMode the cache mode, or {@code null} for the configured mode
   * @return the historical keys response
   * @throws FederationFetchException if the keys cannot be fetched, or the response is from another entity
   */
  private @NonNull HistoricalKeysJwt historicalKeys(final @NonNull EntityConfigurationJwt entityConfiguration,
      final @Nullable CacheMode cacheMode) throws FederationFetchException {
    return FederationClientChecks.checkHistoricalKeysIssuer(entityConfiguration,
        this.historicalKeys(FederationEndpoint.HISTORICAL_KEYS.getEndpointUri(entityConfiguration), cacheMode,
            entityConfiguration));
  }

  /**
   * Fetches a value.
   *
   * @param <T> the type of the value
   */
  @FunctionalInterface
  private interface Fetch<T> {

    /**
     * Fetches the value.
     *
     * @return the value
     * @throws FederationFetchException if the fetch fails
     */
    @NonNull T fetch() throws FederationFetchException;
  }

  /**
   * A federation service that is called: an endpoint, the URL and the entity that publishes the endpoint, and for a
   * federation endpoint the request and the metadata that tells whether to authenticate.
   *
   * @param endpoint the endpoint, also for its default cache mode
   * @param uri the URL that is called, with the request parameters of a GET request
   * @param entityId the entity that publishes the endpoint, or {@code null} if it is not known
   * @param target the URL of the endpoint without the request parameters, or {@code null} for a plain GET of
   *     {@code uri}
   * @param parameters the request parameters, or {@code null} for a plain GET of {@code uri}
   * @param post whether the request is a POST even without authentication
   * @param metadata the federation entity metadata of the entity that publishes the endpoint, or {@code null}
   */
  private record Service(@NonNull FederationEndpoint endpoint, @NonNull URI uri, @Nullable EntityID entityId,
      @Nullable URI target, @Nullable RequestParameters parameters, boolean post,
      @Nullable Map<String, Object> metadata) {

    /**
     * Constructor for a plain GET of a URL, without authentication.
     *
     * @param endpoint the endpoint
     * @param uri the URL
     * @param entityId the entity that publishes the endpoint, or {@code null}
     */
    Service(final @NonNull FederationEndpoint endpoint, final @NonNull URI uri, final @Nullable EntityID entityId) {
      this(endpoint, uri, entityId, null, null, false, null);
    }
  }

  /**
   * Describes a request to a federation endpoint.
   *
   * @param endpoint the endpoint
   * @param target the URL of the endpoint
   * @param parameters the request parameters
   * @param post whether the request is a POST even without authentication
   * @param owner the Entity Configuration of the entity that publishes the endpoint, or {@code null} if it is not
   *     known, in which case the request is not authenticated
   * @return the service
   */
  private static @NonNull Service service(final @NonNull FederationEndpoint endpoint, final @NonNull URI target,
      final @NonNull RequestParameters parameters, final boolean post, final @Nullable EntityConfigurationJwt owner) {
    final URI uri = post ? checkEndpoint(target) : withQuery(target, parameters);
    return new Service(endpoint, uri, owner != null ? owner.getSubject() : null, target, parameters, post,
        owner != null ? owner.getClaimsSet().getMetadata(EntityType.FEDERATION_ENTITY.getValue()) : null);
  }

  /**
   * Sends a request to a federation endpoint, authenticated if the endpoint accepts or requires it and the callback
   * gives the authentication: then as a POST with the parameters and the authentication in the body.
   *
   * @param service the service
   * @param contentTypes the content types that the specifications give for the response
   * @return the body of the response
   * @throws FederationFetchException if the call fails, or the endpoint requires authentication that the callback
   *     does not give
   */
  private @NonNull String request(final @NonNull Service service, final @NonNull String... contentTypes)
      throws FederationFetchException {
    final URI target = service.target();
    final RequestParameters parameters = service.parameters();
    final FederationEndpoint endpoint = service.endpoint();
    final EntityID entityId = service.entityId();
    if (target == null || parameters == null) {
      return this.call(service.uri(), () -> this.get(service.uri(), endpoint, entityId), contentTypes);
    }
    final ClientAuthentication authentication = this.authenticate(service);
    if (authentication != null) {
      final String form = parameters.copy().addAll(authentication.getParameters()).encode();
      return this.call(service.uri(), "POST", form, authentication.getHeaders(),
          () -> this.postForm(target, form, authentication.getHeaders(), endpoint, entityId), contentTypes);
    }
    if (service.post()) {
      final String form = parameters.encode();
      return this.call(service.uri(), "POST", form, Map.of(),
          () -> this.postForm(target, form, Map.of(), endpoint, entityId), contentTypes);
    }
    return this.call(service.uri(), () -> this.get(service.uri(), endpoint, entityId), contentTypes);
  }

  /**
   * Gives the cache key of a request. For an endpoint that accepts authentication, when the callback names the entity
   * it authenticates as, the entity is added, so that responses are not shared between entities.
   *
   * @param service the service
   * @param requestKey the cache key of the request
   * @return the cache key
   */
  private @NonNull String cacheKey(final @NonNull Service service, final @NonNull String requestKey) {
    final EntityID authenticatingEntity = this.authentication.getEntityId();
    if (authenticatingEntity == null || authenticationMethods(service).stream().allMatch(NONE::equals)) {
      return requestKey;
    }
    return requestKey + " as " + authenticatingEntity.getValue();
  }

  /**
   * Gives the authentication methods that an endpoint lists in its {@code *_auth_methods} metadata.
   *
   * @param service the service
   * @return the methods, empty if the endpoint lists none or is not known
   */
  private static @NonNull List<String> authenticationMethods(final @NonNull Service service) {
    final Map<String, Object> metadata = service.metadata();
    if (metadata == null || service.entityId() == null || service.target() == null) {
      return List.of();
    }
    return stringList(metadata.get(service.endpoint().getMetadataParameter() + AUTH_METHODS));
  }

  /**
   * Gives the client authentication of a request: asks the callback when the endpoint's {@code *_auth_methods}
   * metadata lists methods other than {@code none}.
   *
   * @param service the service
   * @return the authentication, or {@code null} to send the request without
   * @throws FederationFetchException with {@link FetchError.Type#AUTHENTICATION_REQUIRED} if the endpoint requires
   *     authentication that the callback does not give
   */
  private @Nullable ClientAuthentication authenticate(final @NonNull Service service)
      throws FederationFetchException {
    final Map<String, Object> metadata = service.metadata();
    final EntityID entityId = service.entityId();
    final URI target = service.target();
    if (metadata == null || entityId == null || target == null) {
      return null;
    }
    final List<String> methods = stringList(metadata.get(service.endpoint().getMetadataParameter() + AUTH_METHODS));
    if (methods.stream().allMatch(NONE::equals)) {
      return null;
    }
    final List<JWSAlgorithm> algorithms = stringList(metadata.get(SIGNING_ALGORITHMS)).stream()
        .map(JWSAlgorithm::parse)
        .toList();
    final ClientAuthenticationRequest request =
        new ClientAuthenticationRequest(service.endpoint(), target, entityId, methods, algorithms);
    String failure = null;
    try {
      final Optional<ClientAuthentication> authentication = this.authentication.authenticate(request);
      if (authentication.isPresent()) {
        log.debug("Authenticating to the {} of {} with {}", service.endpoint(), entityId,
            authentication.get().getMethod());
        return authentication.get();
      }
    }
    catch (final FederationSigningException e) {
      failure = e.getMessage();
    }
    if (methods.contains(NONE)) {
      log.debug("Sending the request to the {} of {} without client authentication", service.endpoint(), entityId);
      return null;
    }
    final String message = "The %s of %s requires client authentication with %s, which the client cannot give%s"
        .formatted(service.endpoint(), entityId, methods, failure != null ? ": " + failure : "");
    log.warn(message);
    throw new FederationFetchException(FetchError.authenticationRequired(message));
  }

  /**
   * Reads a metadata value that is a list of strings.
   *
   * @param value the value, or {@code null}
   * @return the strings, empty if the value is not a list
   */
  private static @NonNull List<String> stringList(final @Nullable Object value) {
    if (!(value instanceof final List<?> list)) {
      return List.of();
    }
    return list.stream().filter(String.class::isInstance).map(String.class::cast).toList();
  }

  /**
   * Told when a fetched value replaces a cached value.
   *
   * @param <T> the type of the value
   */
  @FunctionalInterface
  private interface Replaced<T> {

    /**
     * Called with the cached value and the value that replaces it.
     *
     * @param previous the cached value
     * @param value the new value
     */
    void replaced(@NonNull T previous, @NonNull T value);
  }

  /**
   * Gets a value according to the cache mode, see {@link CacheMode}.
   *
   * @param <T> the type of the value
   * @param service the service that is called
   * @param cacheMode the cache mode, or {@code null} for the default of the endpoint
   * @param requestKey the cache key of the request, before it is made specific to the authenticating entity
   * @param cache gives the cache for the type of value
   * @param fetch fetches the value
   * @param expirationTime gives the expiration time of a fetched value, {@code null} if it does not expire
   * @param usable tells whether a cached value can be used for this call
   * @param replaced told when a fetched value replaces a cached value, or {@code null}
   * @return the value
   * @throws FederationFetchException if the value cannot be obtained
   */
  private <T> @NonNull T cached(final @NonNull Service service, final @Nullable CacheMode cacheMode,
      final @NonNull String requestKey, final @NonNull Function<Caches, FederationFetchCache<T>> cache,
      final @NonNull Fetch<T> fetch, final @NonNull Function<T, @Nullable Instant> expirationTime,
      final @NonNull Predicate<T> usable, final @Nullable Replaced<T> replaced) throws FederationFetchException {
    final Fetch<T> observed = () -> this.observe(service, fetch);
    final String key = this.cacheKey(service, requestKey);
    final CacheMode mode = cacheMode != null ? cacheMode : this.cacheSettings.mode(service.endpoint());
    if (mode == CacheMode.NO_CACHE || this.caches == null) {
      log.debug("Fetching {} ({}) without the cache", key, service.endpoint());
      return observed.fetch();
    }
    final FederationFetchCache<T> fetchCache = cache.apply(this.caches);
    switch (mode) {
      case REFRESH -> {
        log.debug("Fetching {} ({}), replacing any cached value", key, service.endpoint());
        return this.fetchAndStore(key, fetchCache, observed, expirationTime, replaced);
      }
      case REFRESH_WITH_FALLBACK -> {
        log.debug("Fetching {} ({}), with the cached value as fallback", key, service.endpoint());
        try {
          return this.fetchAndStore(key, fetchCache, observed, expirationTime, replaced);
        }
        catch (final FederationFetchException e) {
          final CachedValue<T> fallback = fetchCache.get(key);
          final T value = usableValue(fallback, usable);
          if (fallback == null || value == null) {
            throw e;
          }
          log.warn("Fetch of {} failed, using the cached value: {}", key, e.getError());
          this.staleValueUsed(service, e.getError(), fallback.metadata());
          return value;
        }
      }
      default -> {
        final Instant now = this.cacheSettings.clockSettings().now();
        final CachedValue<T> cached = fetchCache.get(key);
        final T value = usableValue(cached, usable);
        if (cached != null && value != null) {
          if (!this.isRefreshDue(value, cached.metadata(), now) || cached.metadata().isWaitingToRetry(now)) {
            log.debug("Using the cached value of {} ({})", key, service.endpoint());
            return value;
          }
          try {
            log.debug("Refreshing the cached value of {} ({})", key, service.endpoint());
            return this.fetchAndStore(key, fetchCache, observed, expirationTime, replaced);
          }
          catch (final FederationFetchException e) {
            log.warn("Refresh of {} failed, using the cached value: {}", key, e.getError());
            this.staleValueUsed(service, e.getError(), cached.metadata());
            return value;
          }
        }
        if (cached != null && cached.metadata().isWaitingToRetry(now)) {
          final CacheEntryMetadata.LastError lastError = Objects.requireNonNull(cached.metadata().lastError());
          log.debug("Not fetching {} before {}, the last fetch failed: {}", key, lastError.retryAfter(),
              lastError.error());
          throw new FederationFetchException(lastError.error());
        }
        log.debug("No usable cached value of {} ({}), fetching it", key, service.endpoint());
        return this.fetchAndStore(key, fetchCache, observed, expirationTime, replaced);
      }
    }
  }

  /**
   * Fetches a value and stores it, or records the error if the fetch fails. Simultaneous calls for the same key share
   * one fetch.
   *
   * @param <T> the type of the value
   * @param key the cache key
   * @param cache the cache
   * @param fetch fetches the value
   * @param expirationTime gives the expiration time of a fetched value, {@code null} if it does not expire
   * @param replaced told when the fetched value replaces a cached value, or {@code null}
   * @return the value
   * @throws FederationFetchException if the fetch fails
   */
  @SuppressWarnings("unchecked")
  private <T> @NonNull T fetchAndStore(final @NonNull String key, final @NonNull FederationFetchCache<T> cache,
      final @NonNull Fetch<T> fetch, final @NonNull Function<T, @Nullable Instant> expirationTime,
      final @Nullable Replaced<T> replaced) throws FederationFetchException {
    final CompletableFuture<Object> future = new CompletableFuture<>();
    final CompletableFuture<Object> ongoing = this.fetches.putIfAbsent(key, future);
    if (ongoing != null) {
      log.debug("Waiting for the ongoing fetch of {}", key);
      return (T) awaitFetch(key, ongoing);
    }
    try {
      final CachedValue<T> previous = replaced != null && this.listeners.hasListeners(FederationClientListener.class)
          ? cache.get(key)
          : null;
      final T value = fetch.fetch();
      final Instant expiration = expirationTime.apply(value);
      cache.put(key, value, expiration);
      log.debug("Stored {} in the cache, expires {}", key, expiration != null ? expiration : "never");
      future.complete(value);
      if (replaced != null && previous != null && previous.value() != null) {
        replaced.replaced(previous.value(), value);
      }
      return value;
    }
    catch (final FederationFetchException e) {
      cache.recordError(key, e.getError(), this.cacheSettings.retryDelay());
      log.debug("Recorded the failed fetch of {} in the cache, not fetched again for {}: {}", key,
          this.cacheSettings.retryDelay(), e.getError());
      future.completeExceptionally(e);
      throw e;
    }
    catch (final RuntimeException e) {
      future.completeExceptionally(e);
      throw e;
    }
    finally {
      this.fetches.remove(key, future);
    }
  }

  /**
   * Makes a call to a federation service, and tells the {@link FederationClientListener}s how it went.
   *
   * @param <T> the type of the value
   * @param service the service
   * @param fetch makes the call
   * @return the value
   * @throws FederationFetchException if the call fails
   */
  private <T> @NonNull T observe(final @NonNull Service service, final @NonNull Fetch<T> fetch)
      throws FederationFetchException {
    if (!this.listeners.hasListeners(FederationClientListener.class)) {
      return fetch.fetch();
    }
    final long start = System.nanoTime();
    try {
      final T value = fetch.fetch();
      this.serviceCalled(service, null, start);
      return value;
    }
    catch (final FederationFetchException e) {
      if (e.getError().type() != FetchError.Type.AUTHENTICATION_REQUIRED) {
        this.serviceCalled(service, e.getError(), start);
      }
      throw e;
    }
  }

  /**
   * Publishes the event of a call to a federation service.
   *
   * @param service the service
   * @param error what went wrong, or {@code null}
   * @param start the start of the call, from {@link System#nanoTime()}
   */
  private void serviceCalled(final @NonNull Service service, final @Nullable FetchError error, final long start) {
    final Duration duration = Duration.ofNanos(System.nanoTime() - start);
    final FederationServiceCallEvent.Outcome outcome = outcome(error);
    this.listeners.publish(FederationClientListener.class,
        () -> new FederationServiceCallEvent(this.cacheSettings.clockSettings().now(), service.endpoint(),
            service.uri(), service.entityId(), outcome,
            outcome == FederationServiceCallEvent.Outcome.SUCCESS ? null : error, duration),
        FederationClientListener::onServiceCall);
  }

  /**
   * Gives the outcome of a call. An answer that the subject is not known counts as a success.
   *
   * @param error what went wrong, or {@code null}
   * @return the outcome
   */
  private static FederationServiceCallEvent.@NonNull Outcome outcome(final @Nullable FetchError error) {
    if (error == null) {
      return FederationServiceCallEvent.Outcome.SUCCESS;
    }
    return switch (error.type()) {
      case TIMEOUT, CONNECTION_ERROR -> FederationServiceCallEvent.Outcome.UNREACHABLE;
      case HTTP_STATUS -> Integer.valueOf(NOT_FOUND_STATUS).equals(error.httpStatus())
          || NOT_FOUND.equals(error.errorCode())
          ? FederationServiceCallEvent.Outcome.SUCCESS
          : FederationServiceCallEvent.Outcome.ERROR_RESPONSE;
      default -> FederationServiceCallEvent.Outcome.ERROR_RESPONSE;
    };
  }

  /**
   * Publishes that a cached value was given after a failed fetch.
   *
   * @param service the service
   * @param error what went wrong
   * @param metadata the metadata of the cached value
   */
  private void staleValueUsed(final @NonNull Service service, final @NonNull FetchError error,
      final @NonNull CacheEntryMetadata metadata) {
    this.listeners.publish(FederationClientListener.class,
        () -> new StaleValueUsedEvent(this.cacheSettings.clockSettings().now(), service.endpoint(), service.uri(),
            service.entityId(), error, metadata.lastFetched()),
        FederationClientListener::onStaleValueUsed);
  }

  /**
   * Publishes changed Federation Entity Keys when a fetched Entity Configuration replaces a cached one.
   *
   * @param previous the cached Entity Configuration
   * @param value the new Entity Configuration
   */
  private void keysReplaced(final @NonNull EntityConfigurationJwt previous,
      final @NonNull EntityConfigurationJwt value) {
    final Set<String> previousKeyIds = keyIds(previous.getJwks());
    final Set<String> keyIds = keyIds(value.getJwks());
    if (!previousKeyIds.equals(keyIds)) {
      log.info("The Federation Entity Keys of {} changed from {} to {}", value.getSubject(), previousKeyIds, keyIds);
      this.listeners.publish(FederationClientListener.class,
          () -> new EntityKeysChangedEvent(this.cacheSettings.clockSettings().now(), value.getSubject(),
              previousKeyIds, keyIds),
          FederationClientListener::onEntityKeysChanged);
    }
  }

  /**
   * Gives the key identifiers of a JWK Set.
   *
   * @param jwks the JWK Set
   * @return the key identifiers, without keys that have none
   */
  private static @NonNull Set<String> keyIds(final @NonNull JWKSet jwks) {
    return jwks.getKeys().stream()
        .map(JWK::getKeyID)
        .filter(Objects::nonNull)
        .collect(Collectors.toCollection(TreeSet::new));
  }

  /**
   * Waits for a fetch made by another call.
   *
   * @param key the cache key, for messages
   * @param fetch the fetch
   * @return the value
   * @throws FederationFetchException if the fetch failed, or the thread was interrupted
   */
  private static @NonNull Object awaitFetch(final @NonNull String key, final @NonNull CompletableFuture<Object> fetch)
      throws FederationFetchException {
    try {
      return fetch.get();
    }
    catch (final ExecutionException e) {
      if (e.getCause() instanceof final FederationFetchException fetchException) {
        throw new FederationFetchException(fetchException.getError(), fetchException);
      }
      if (e.getCause() instanceof final RuntimeException runtimeException) {
        throw runtimeException;
      }
      throw new IllegalStateException(e.getCause());
    }
    catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new FederationFetchException(
          FetchError.connectionError("Interrupted while waiting for the fetch of " + key), e);
    }
  }

  /**
   * Tells whether a cached value is due for refresh, see {@link CacheSettings}.
   *
   * @param value the value
   * @param metadata the metadata of the cache entry
   * @param now the current time
   * @return whether the value should be fetched again
   */
  private boolean isRefreshDue(final @NonNull Object value, final @NonNull CacheEntryMetadata metadata,
      final @NonNull Instant now) {
    final Instant lastFetched = Objects.requireNonNull(metadata.lastFetched());
    final Instant expirationTime = metadata.valueExpirationTime();
    final Instant refreshTime;
    if (expirationTime == null) {
      refreshTime = lastFetched.plus(this.cacheSettings.refreshPeriod());
    }
    else {
      final Instant start = value instanceof final AbstractFederationJwt jwt && jwt.getIssueTime() != null
          && expirationTime.equals(jwt.getExpirationTime())
          ? jwt.getIssueTime()
          : lastFetched;
      final long lifetime = Math.max(0, Duration.between(start, expirationTime).toMillis());
      refreshTime = start.plusMillis((long) (lifetime * this.cacheSettings.refreshFactor()));
    }
    final Instant earliest = lastFetched.plus(this.cacheSettings.retryDelay());
    return !now.isBefore(refreshTime.isAfter(earliest) ? refreshTime : earliest);
  }

  /**
   * Gives the expiration time of a JWK Set fetched now: the earlier of its own expiration time, if any, and the time
   * to live of JWK Sets.
   *
   * @param expirationTime the expiration time of the JWK Set, or {@code null}
   * @return the expiration time in the cache
   */
  private @NonNull Instant jwksExpirationTime(final @Nullable Instant expirationTime) {
    final Instant limit = this.cacheSettings.clockSettings().now().plus(this.cacheSettings.jwksTimeToLive());
    return expirationTime != null && expirationTime.isBefore(limit) ? expirationTime : limit;
  }

  /**
   * Parses a JWK Set that must hold public keys only.
   *
   * @param body the response
   * @return the JWK Set
   * @throws FederationValidationException if the response is not a JWK Set, or holds a private key
   */
  private static @NonNull JWKSet parsePublicJwkSet(final @NonNull String body) throws FederationValidationException {
    final JWKSet jwkSet;
    try {
      jwkSet = JWKSet.parse(body);
    }
    catch (final ParseException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWKS, "Not a JWK Set: " + e.getMessage(), e);
    }
    for (final JWK key : jwkSet.getKeys()) {
      if (key.isPrivate()) {
        throw new FederationValidationException(ErrorCodes.INVALID_JWKS,
            "The JWK Set holds a private key (kid %s)".formatted(key.getKeyID()));
      }
    }
    return jwkSet;
  }

  /**
   * Parses a JSON object.
   *
   * @param body the response
   * @return the object, which cannot be modified at the top level
   * @throws FederationValidationException if the response is not a JSON object
   */
  private static @NonNull Map<String, Object> parseJsonObject(final @NonNull String body)
      throws FederationValidationException {
    try {
      return Collections.unmodifiableMap(com.nimbusds.oauth2.sdk.util.JSONObjectUtils.parse(body));
    }
    catch (final com.nimbusds.oauth2.sdk.ParseException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_JSON, "Not a JSON object: " + e.getMessage(), e);
    }
  }

  /**
   * Gives the expiration time of a response without {@code exp} fetched now.
   *
   * @return the expiration time
   */
  private @NonNull Instant defaultExpirationTime() {
    return this.cacheSettings.clockSettings().now().plus(this.cacheSettings.defaultTimeToLive());
  }

  /**
   * Gives the value of a cache entry if it can be used.
   *
   * @param <T> the type of the value
   * @param cached the cache entry, or {@code null}
   * @param usable tells whether the value can be used
   * @return the value, or {@code null}
   */
  private static <T> @Nullable T usableValue(final @Nullable CachedValue<T> cached,
      final @NonNull Predicate<T> usable) {
    return cached != null && cached.value() != null && usable.test(cached.value()) ? cached.value() : null;
  }

  /**
   * Checks that an Entity Configuration is issued by and about the given entity.
   *
   * @param entityId the entity identifier
   * @param entityConfiguration the Entity Configuration
   * @return the Entity Configuration
   * @throws FederationFetchException if it is the Entity Configuration of another entity
   */
  private static @NonNull EntityConfigurationJwt checkEntityConfiguration(final @NonNull EntityID entityId,
      final @NonNull EntityConfigurationJwt entityConfiguration) throws FederationFetchException {
    if (!entityId.equals(entityConfiguration.getIssuer()) || !entityId.equals(entityConfiguration.getSubject())) {
      throw new FederationFetchException(FetchError.invalidResponse(
          "Expected the Entity Configuration of %s but got one with iss %s and sub %s"
              .formatted(entityId, entityConfiguration.getIssuer(), entityConfiguration.getSubject())));
    }
    return entityConfiguration;
  }

  /**
   * Checks that a Subordinate Statement is about the requested subject.
   *
   * @param uri the request URL, for the error message
   * @param subject the requested subject
   * @param statement the Subordinate Statement
   * @return the Subordinate Statement
   * @throws FederationFetchException if it is about another entity
   */
  private static @NonNull SubordinateStatementJwt checkSubject(final @NonNull URI uri, final @NonNull EntityID subject,
      final @NonNull SubordinateStatementJwt statement) throws FederationFetchException {
    if (!subject.equals(statement.getSubject())) {
      throw new FederationFetchException(FetchError.invalidResponse(
          "Expected a Subordinate Statement about %s from %s but got one about %s"
              .formatted(subject, uri, statement.getSubject())));
    }
    return statement;
  }

  /**
   * Checks that a trust mark has the requested subject and trust mark type.
   *
   * @param uri the request URL, for the error message
   * @param trustMarkType the requested trust mark type
   * @param subject the requested subject
   * @param trustMark the trust mark
   * @return the trust mark
   * @throws FederationFetchException if it has another subject or trust mark type
   */
  private static @NonNull TrustMarkJwt checkTrustMark(final @NonNull URI uri, final @NonNull String trustMarkType,
      final @NonNull EntityID subject, final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
    if (!subject.equals(trustMark.getSubject()) || !trustMarkType.equals(trustMark.getTrustMarkType())) {
      throw new FederationFetchException(FetchError.invalidResponse(
          "Expected a trust mark of type %s about %s from %s but got one of type %s about %s"
              .formatted(trustMarkType, subject, uri, trustMark.getTrustMarkType(), trustMark.getSubject())));
    }
    return trustMark;
  }

  /**
   * Checks that a resolve response is about the requested subject.
   *
   * @param uri the request URL, for the error message
   * @param subject the requested subject
   * @param response the resolve response
   * @return the resolve response
   * @throws FederationFetchException if it is about another entity
   */
  private static @NonNull ResolveResponseJwt checkResolveSubject(final @NonNull URI uri,
      final @NonNull EntityID subject, final @NonNull ResolveResponseJwt response) throws FederationFetchException {
    if (!subject.equals(response.getSubject())) {
      throw new FederationFetchException(FetchError.invalidResponse(
          "Expected a resolve response about %s from %s but got one about %s"
              .formatted(subject, uri, response.getSubject())));
    }
    return response;
  }

  /**
   * Gives the URL of the Entity Configuration of an entity: the entity identifier without a trailing {@code /}, plus
   * {@value #WELL_KNOWN_PATH} (OpenID Federation 1.0, Section 9).
   *
   * @param entityId the entity identifier
   * @return the URL
   */
  public static @NonNull URI wellKnownUri(final @NonNull EntityID entityId) {
    final String value = entityId.getValue();
    return URI.create((value.endsWith("/") ? value.substring(0, value.length() - 1) : value) + WELL_KNOWN_PATH);
  }

  /**
   * An HTTP call.
   */
  @FunctionalInterface
  private interface HttpCall {

    /**
     * Makes the call.
     *
     * @return the response
     * @throws IOException if the call fails
     */
    @NonNull HttpResult call() throws IOException;
  }

  /**
   * Makes a GET call and gives the body of a successful response.
   *
   * @param uri the URL
   * @param call the call
   * @param contentTypes the content types that the specifications give for the response
   * @return the body
   * @throws FederationFetchException if the call fails, the status is not 200 or the body is empty
   */
  private @NonNull String call(final @NonNull URI uri, final @NonNull HttpCall call,
      final @NonNull String... contentTypes) throws FederationFetchException {
    return this.call(uri, "GET", null, Map.of(), call, contentTypes);
  }

  /**
   * Makes an HTTP call and gives the body of a successful response. The request and the response are logged at
   * DEBUG, and in full at TRACE.
   *
   * @param uri the URL, for messages
   * @param method the HTTP method, for the log
   * @param form the encoded form of a POST, or {@code null}, for the log
   * @param headers the extra headers of the request, for the log
   * @param call the call
   * @param contentTypes the content types that the specifications give for the response
   * @return the body
   * @throws FederationFetchException if the call fails, the status is not 200 or the body is empty
   */
  private @NonNull String call(final @NonNull URI uri, final @NonNull String method, final @Nullable String form,
      final @NonNull Map<String, String> headers, final @NonNull HttpCall call, final @NonNull String... contentTypes)
      throws FederationFetchException {
    log.debug("Sending {} request to {}", method, uri);
    if (log.isTraceEnabled()) {
      log.trace("{} request to {}{}{}", method, uri,
          headers.isEmpty() ? "" : "\nHeaders: " + headers,
          form != null ? "\nForm parameters:\n" + HttpTraceFormatter.formatForm(form) : "");
    }
    final long start = System.nanoTime();
    final HttpResult result;
    try {
      result = call.call();
    }
    catch (final IOException e) {
      final String message = "Request to %s failed: %s".formatted(uri, e.getMessage());
      log.debug("{} request to {} failed after {} ms: {}", method, uri, elapsedMillis(start), e.getMessage());
      throw new FederationFetchException(
          isTimeout(e) ? FetchError.timeout(message) : FetchError.connectionError(message), e);
    }
    log.debug("Response from {} with status {} after {} ms", uri, result.status(), elapsedMillis(start));
    if (log.isTraceEnabled()) {
      log.trace("Response from {} with status {} and Content-Type {}:\n{}", uri, result.status(),
          result.contentType(), HttpTraceFormatter.formatBody(result.body()));
    }
    if (result.status() != 200) {
      throw new FederationFetchException(httpStatusError(uri, result));
    }
    if (Arrays.stream(contentTypes).noneMatch(contentType -> isMediaType(result.contentType(), contentType))) {
      log.info("Response from {} has Content-Type {}, expected {}; it is accepted", uri, result.contentType(),
          String.join(" or ", contentTypes));
    }
    if (result.body() == null || result.body().isBlank()) {
      throw new FederationFetchException(FetchError.invalidResponse("Empty response from %s".formatted(uri)));
    }
    return result.body();
  }

  /**
   * Parses a response body.
   *
   * @param <T> the type of the result
   * @param source where the body came from, for messages
   * @param body the body
   * @param parser the parser
   * @return the result
   * @throws FederationFetchException if the body is not valid
   */
  private <T> @NonNull T parse(final @NonNull Object source, final @NonNull String body,
      final @NonNull BodyParser<T> parser) throws FederationFetchException {
    try {
      return parser.parse(body.strip());
    }
    catch (final FederationValidationException e) {
      throw new FederationFetchException(
          FetchError.invalidResponse("Invalid response from %s: %s".formatted(source, e.getMessage())), e);
    }
  }

  /**
   * Gives the milliseconds since a start time.
   *
   * @param start the start, from {@link System#nanoTime()}
   * @return the milliseconds
   */
  private static long elapsedMillis(final long start) {
    return Duration.ofNanos(System.nanoTime() - start).toMillis();
  }

  /**
   * Creates the error for a response with an HTTP status that is not a success. If the body is a JSON error response
   * (OpenID Federation 1.0, Section 8.9), its {@code error} code is kept, and the message holds the code and the
   * description.
   *
   * @param uri the URL that was called
   * @param result the result
   * @return the error
   */
  private static @NonNull FetchError httpStatusError(final @NonNull URI uri, final @NonNull HttpResult result) {
    if (result.body() != null) {
      try {
        final Map<String, Object> error = JSONObjectUtils.parse(result.body());
        if (error.get("error") instanceof final String code) {
          return FetchError.httpStatus(result.status(), code,
              error.get("error_description") instanceof final String description
                  ? "%s from %s: %s".formatted(code, uri, description)
                  : "%s from %s".formatted(code, uri));
        }
      }
      catch (final ParseException e) {
        // Not a JSON error response
      }
    }
    return FetchError.httpStatus(result.status(), "HTTP status %d from %s".formatted(result.status(), uri));
  }


  /**
   * Tells whether an exception, or one of its causes, is a timeout.
   *
   * @param e the exception
   * @return whether it is a timeout
   */
  private static boolean isTimeout(final @NonNull Throwable e) {
    for (Throwable t = e; t != null; t = t.getCause()) {
      if (t instanceof HttpTimeoutException || t instanceof SocketTimeoutException) {
        return true;
      }
    }
    return false;
  }

  /**
   * Tells whether a {@code Content-Type} header has the given media type.
   *
   * @param contentType the header, or {@code null}
   * @param mediaType the media type
   * @return whether the media type matches, ignoring case and parameters
   */
  private static boolean isMediaType(final @Nullable String contentType, final @NonNull String mediaType) {
    if (contentType == null) {
      return false;
    }
    final int separator = contentType.indexOf(';');
    return (separator >= 0 ? contentType.substring(0, separator) : contentType).strip().equalsIgnoreCase(mediaType);
  }

  /**
   * Checks an entity identifier given by the caller.
   *
   * @param entityId the entity identifier
   * @param name the name of the parameter, for messages
   * @throws IllegalArgumentException if the entity identifier is not valid
   */
  private static void checkEntityId(final @NonNull EntityID entityId, final @NonNull String name) {
    try {
      EntityIdentifierUtils.validate(Objects.requireNonNull(entityId, name + " must not be null"));
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new IllegalArgumentException(e.getMessage(), e);
    }
  }

  /**
   * Checks an endpoint given by the caller: it must use the {@code https} scheme, have a host and have no fragment
   * (OpenID Federation 1.0, Section 5.1.1).
   *
   * @param endpoint the endpoint
   * @return the endpoint
   * @throws IllegalArgumentException if the endpoint is not valid
   */
  private static @NonNull URI checkEndpoint(final @NonNull URI endpoint) {
    Objects.requireNonNull(endpoint, "endpoint must not be null");
    if (!"https".equalsIgnoreCase(endpoint.getScheme()) || endpoint.getHost() == null) {
      throw new IllegalArgumentException("Endpoint %s must be an https URL with a host".formatted(endpoint));
    }
    if (endpoint.getRawFragment() != null) {
      throw new IllegalArgumentException("Endpoint %s must not have a fragment".formatted(endpoint));
    }
    return endpoint;
  }

  /**
   * Gives the URL of an {@code ec_location} that is not a data URL.
   *
   * @param ecLocation the {@code ec_location}
   * @return the URL
   * @throws FederationFetchException if the value is not an {@code https} URL with a host
   */
  private static @NonNull URI ecLocationUri(final @NonNull String ecLocation) throws FederationFetchException {
    final String message = ("ec_location '%s' is not an https URL or a data URL with the media type "
        + "application/entity-statement+jwt").formatted(ecLocation);
    final URI uri;
    try {
      uri = new URI(ecLocation);
    }
    catch (final URISyntaxException e) {
      throw new FederationFetchException(FetchError.invalidResponse(message), e);
    }
    if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
      throw new FederationFetchException(FetchError.invalidResponse(message));
    }
    return uri;
  }

  /**
   * Adds query parameters to an endpoint, after any query it already has.
   *
   * @param endpoint the endpoint
   * @param parameters the parameters
   * @return the URL
   * @throws IllegalArgumentException if the endpoint is not valid
   */
  private static @NonNull URI withQuery(final @NonNull URI endpoint, final @NonNull RequestParameters parameters) {
    checkEndpoint(endpoint);
    if (parameters.isEmpty()) {
      return endpoint;
    }
    final String query = endpoint.getRawQuery();
    final String separator = query == null ? "?" : query.isEmpty() ? "" : "&";
    return URI.create(endpoint + separator + parameters.encode());
  }

  /**
   * A view of the client where all calls use one cache mode. The shortcut methods look up Entity Configurations as
   * the client does, and use the cache mode of the view for the last request.
   */
  private final class CacheModeClient implements FederationClient, JwksFetcher, MetadataFetcher {

    /** The cache mode. */
    private final CacheMode cacheMode;

    /**
     * Constructor.
     *
     * @param cacheMode the cache mode
     */
    CacheModeClient(final @NonNull CacheMode cacheMode) {
      this.cacheMode = cacheMode;
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull EntityConfigurationJwt entityConfiguration(final @NonNull EntityID entityId,
        final @Nullable String ecLocation) throws FederationFetchException {
      return AbstractFederationClient.this.entityConfiguration(entityId, ecLocation, this.cacheMode);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull SubordinateStatementJwt fetch(final @NonNull URI endpoint, final @NonNull EntityID subject)
        throws FederationFetchException {
      return AbstractFederationClient.this.fetch(endpoint, subject, this.cacheMode, null);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull SubordinateStatementJwt fetch(final @NonNull EntityID superior, final @NonNull EntityID subject)
        throws FederationFetchException {
      return this.fetch(AbstractFederationClient.this.lookupEntityConfiguration(superior), subject);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull List<EntityID> subordinateListing(final @NonNull URI endpoint,
        final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
      return AbstractFederationClient.this.subordinateListing(endpoint, filter, this.cacheMode, null);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull List<EntityID> subordinateListing(final @NonNull EntityID entityId,
        final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
      return this.subordinateListing(AbstractFederationClient.this.lookupEntityConfiguration(entityId), filter);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull TrustMarkJwt trustMark(final @NonNull URI endpoint, final @NonNull String trustMarkType,
        final @NonNull EntityID subject) throws FederationFetchException {
      return AbstractFederationClient.this.trustMark(endpoint, trustMarkType, subject, this.cacheMode, null);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull TrustMarkJwt trustMark(final @NonNull EntityID issuer, final @NonNull String trustMarkType,
        final @NonNull EntityID subject) throws FederationFetchException {
      return this.trustMark(AbstractFederationClient.this.lookupEntityConfiguration(issuer), trustMarkType, subject);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull List<EntityID> trustMarkedListing(final @NonNull URI endpoint,
        final @NonNull String trustMarkType, final @Nullable EntityID subject) throws FederationFetchException {
      return AbstractFederationClient.this.trustMarkedListing(endpoint, trustMarkType, subject, this.cacheMode,
          null);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull List<EntityID> trustMarkedListing(final @NonNull EntityID issuer,
        final @NonNull String trustMarkType, final @Nullable EntityID subject) throws FederationFetchException {
      return this.trustMarkedListing(AbstractFederationClient.this.lookupEntityConfiguration(issuer), trustMarkType,
          subject);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull URI endpoint,
        final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
      return AbstractFederationClient.this.trustMarkStatus(endpoint, trustMark, this.cacheMode, null);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull TrustMarkJwt trustMark)
        throws FederationFetchException {
      return this.trustMarkStatus(AbstractFederationClient.this.lookupEntityConfiguration(trustMark.getIssuer()),
          trustMark);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull ResolveResponseJwt resolve(final @NonNull URI endpoint, final @NonNull EntityID subject,
        final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes)
        throws FederationFetchException {
      return AbstractFederationClient.this.resolve(endpoint, subject, trustAnchors, entityTypes, this.cacheMode,
          null);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull ResolveResponseJwt resolve(final @NonNull EntityID resolver, final @NonNull EntityID subject,
        final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes)
        throws FederationFetchException {
      return this.resolve(AbstractFederationClient.this.lookupEntityConfiguration(resolver), subject, trustAnchors,
          entityTypes);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull HistoricalKeysJwt historicalKeys(final @NonNull URI endpoint) throws FederationFetchException {
      return AbstractFederationClient.this.historicalKeys(endpoint, this.cacheMode, null);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull HistoricalKeysJwt historicalKeys(final @NonNull EntityID entityId)
        throws FederationFetchException {
      return this.historicalKeys(AbstractFederationClient.this.lookupEntityConfiguration(entityId));
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull SubordinateStatementJwt fetch(final @NonNull EntityConfigurationJwt superior,
        final @NonNull EntityID subject) throws FederationFetchException {
      return AbstractFederationClient.this.fetch(superior, subject, this.cacheMode);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull List<EntityID> subordinateListing(final @NonNull EntityConfigurationJwt entityConfiguration,
        final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
      return AbstractFederationClient.this.subordinateListing(
          FederationEndpoint.SUBORDINATE_LISTING.getEndpointUri(entityConfiguration), filter, this.cacheMode,
          entityConfiguration);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull TrustMarkJwt trustMark(final @NonNull EntityConfigurationJwt issuer,
        final @NonNull String trustMarkType, final @NonNull EntityID subject) throws FederationFetchException {
      return AbstractFederationClient.this.trustMark(issuer, trustMarkType, subject, this.cacheMode);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull List<EntityID> trustMarkedListing(final @NonNull EntityConfigurationJwt issuer,
        final @NonNull String trustMarkType, final @Nullable EntityID subject) throws FederationFetchException {
      return AbstractFederationClient.this.trustMarkedListing(
          FederationEndpoint.TRUST_MARKED_LISTING.getEndpointUri(issuer), trustMarkType, subject, this.cacheMode,
          issuer);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull EntityConfigurationJwt issuer,
        final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
      return AbstractFederationClient.this.trustMarkStatus(issuer, trustMark, this.cacheMode);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull ResolveResponseJwt resolve(final @NonNull EntityConfigurationJwt resolver,
        final @NonNull EntityID subject, final @NonNull List<EntityID> trustAnchors,
        final @NonNull List<EntityType> entityTypes) throws FederationFetchException {
      return AbstractFederationClient.this.resolve(FederationEndpoint.RESOLVE.getEndpointUri(resolver), subject,
          trustAnchors, entityTypes, this.cacheMode, resolver);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull HistoricalKeysJwt historicalKeys(final @NonNull EntityConfigurationJwt entityConfiguration)
        throws FederationFetchException {
      return AbstractFederationClient.this.historicalKeys(entityConfiguration, this.cacheMode);
    }

    /**
     * Fetches a JWK Set with the cache mode of this client, unless another is given.
     */
    @Override
    public @NonNull JWKSet jwks(final @NonNull URI jwksUri, final @Nullable CacheMode cacheMode)
        throws FederationFetchException {
      return AbstractFederationClient.this.jwks(jwksUri, cacheMode != null ? cacheMode : this.cacheMode);
    }

    /**
     * Fetches a signed JWK Set with the cache mode of this client, unless another is given.
     */
    @Override
    public @NonNull SignedJwksJwt signedJwks(final @NonNull URI signedJwksUri, final @Nullable CacheMode cacheMode)
        throws FederationFetchException {
      return AbstractFederationClient.this.signedJwks(signedJwksUri, cacheMode != null ? cacheMode : this.cacheMode);
    }

    /**
     * Fetches metadata with the cache mode of this client, unless another is given.
     */
    @Override
    public @NonNull Map<String, Object> metadata(final @NonNull URI uri, final @Nullable CacheMode cacheMode)
        throws FederationFetchException {
      return AbstractFederationClient.this.metadata(uri, cacheMode != null ? cacheMode : this.cacheMode);
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull FederationClient withCacheMode(final @NonNull CacheMode cacheMode) {
      return AbstractFederationClient.this.withCacheMode(cacheMode);
    }

    /**
     * Gives a client that authenticates with the callback and uses the cache mode of this client.
     */
    @Override
    public @NonNull FederationClient withClientAuthentication(
        final @NonNull ClientAuthenticationCallback authentication) {
      return AbstractFederationClient.this.withClientAuthentication(authentication).withCacheMode(this.cacheMode);
    }
  }

  /**
   * The parameters of a request, in the order they are added. A name may be added more than once, as for
   * {@code entity_type} and {@code trust_anchor}.
   */
  private static final class RequestParameters {

    /** The parameters. */
    private final List<Parameter> parameters = new ArrayList<>();

    /**
     * A parameter.
     *
     * @param name the name
     * @param value the value
     */
    private record Parameter(@NonNull String name, @NonNull String value) {
    }

    /**
     * Adds a parameter.
     *
     * @param name the name
     * @param value the value
     * @return these parameters
     */
    @NonNull RequestParameters add(final @NonNull String name, final @NonNull String value) {
      this.parameters.add(new Parameter(name, Objects.requireNonNull(value, name + " must not be null")));
      return this;
    }

    /**
     * Adds parameters.
     *
     * @param values the parameters
     * @return this object
     */
    @NonNull RequestParameters addAll(final @NonNull Map<String, String> values) {
      values.forEach(this::add);
      return this;
    }

    /**
     * Gives a copy.
     *
     * @return the copy
     */
    @NonNull RequestParameters copy() {
      final RequestParameters copy = new RequestParameters();
      copy.parameters.addAll(this.parameters);
      return copy;
    }

    /**
     * Tells whether there are no parameters.
     *
     * @return whether there are no parameters
     */
    boolean isEmpty() {
      return this.parameters.isEmpty();
    }

    /**
     * Encodes the parameters as {@code application/x-www-form-urlencoded}, the encoding that OpenID Federation 1.0,
     * Section 8, uses for both query parameters and form bodies. Names and values are encoded as UTF-8, and a space
     * becomes {@code +}.
     *
     * @return the encoded parameters
     */
    @NonNull String encode() {
      return this.parameters.stream()
          .map(p -> URLEncoder.encode(p.name(), StandardCharsets.UTF_8) + "="
              + URLEncoder.encode(p.value(), StandardCharsets.UTF_8))
          .collect(Collectors.joining("&"));
    }
  }

}
