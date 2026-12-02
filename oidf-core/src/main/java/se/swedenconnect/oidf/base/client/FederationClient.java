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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.HistoricalKeysJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;

import java.net.URI;
import java.util.List;

/**
 * A client for the endpoints of OpenID Federation 1.0, Sections 8 and 9.
 * <p>
 * Each method calls one endpoint. Except for the Entity Configuration, the endpoint is given as a URL, which is
 * normally read from the federation entity metadata of the entity that publishes it. The endpoint must use the
 * {@code https} scheme and must not have a fragment.
 * </p>
 * <p>
 * The shortcut methods find the endpoint themselves. Each comes in two forms:
 * </p>
 * <ul>
 * <li>With the {@link EntityID} of the entity that publishes the endpoint. Its Entity Configuration is fetched, and
 * the endpoint is read from it, before the Entity Configuration has been validated. Whatever the endpoint returns must
 * be validated through a trust chain before it is trusted.</li>
 * <li>With the {@link EntityConfigurationJwt} of that entity. The endpoint is read from the given statement, so a
 * caller that has validated it, for example while building a trust chain from a Trust Anchor, controls which metadata
 * is used.</li>
 * </ul>
 * <p>
 * An entity that publishes no usable endpoint gives a {@link FederationFetchException} with
 * {@link se.swedenconnect.oidf.base.FetchError.Type#NO_ENDPOINT}.
 * </p>
 * <p>
 * The responses are parsed into the statement types. A statement whose claims do not match the request, for example
 * a Subordinate Statement about another entity than the one asked for, is rejected with
 * {@link FetchError.Type#INVALID_RESPONSE}, so that a wrong answer is neither cached nor returned. This only compares
 * the claims with the request. The responses are not validated: signatures, time claims and trust are checked by the
 * caller, for example with {@link se.swedenconnect.oidf.base.FederationJwtVerifier FederationJwtVerifier}, and a
 * caller that validates a response must make its own checks of the claims too.
 * </p>
 * <p>
 * An implementation normally caches the responses. The caching is configured when the client is created; for the
 * implementations in this library, with the builder (see {@link AbstractFederationClientBuilder} and
 * {@link CacheSettings}), which sets the cache store and the {@link CacheMode} of each endpoint. Without a cache
 * store, nothing is cached. To use another mode for some calls, {@link #withCacheMode(CacheMode)} gives a client
 * where all calls use that mode.
 * </p>
 *
 * @author Martin Lindström
 */
public interface FederationClient {

  /**
   * Gets the Entity Configuration of an entity from {@code /.well-known/openid-federation} under its entity
   * identifier (OpenID Federation 1.0, Section 9).
   *
   * @param entityId the entity identifier
   * @return the Entity Configuration
   * @throws FederationFetchException if the Entity Configuration cannot be obtained
   */
  default @NonNull EntityConfigurationJwt entityConfiguration(final @NonNull EntityID entityId)
      throws FederationFetchException {
    return this.entityConfiguration(entityId, null);
  }

  /**
   * Gets the Entity Configuration of an entity. If an {@code ec_location} is given, the Entity Configuration is
   * obtained from that location (OpenID Federation Entity Configuration Hosting 1.0, Section 2), which is an
   * {@code https} URL or a data URL. Otherwise it is fetched from {@code /.well-known/openid-federation} under the
   * entity identifier.
   * <p>
   * The {@code iss} and {@code sub} of the Entity Configuration must be the given entity identifier.
   * </p>
   *
   * @param entityId the entity identifier
   * @param ecLocation the {@code ec_location} from a Subordinate Statement about the entity, or {@code null}
   * @return the Entity Configuration
   * @throws FederationFetchException if the Entity Configuration cannot be obtained
   */
  @NonNull EntityConfigurationJwt entityConfiguration(final @NonNull EntityID entityId,
      final @Nullable String ecLocation) throws FederationFetchException;

  /**
   * Fetches a Subordinate Statement from a {@code federation_fetch_endpoint} (OpenID Federation 1.0, Section 8.1).
   * The statement must be about the requested subject, otherwise the call fails with
   * {@link FetchError.Type#INVALID_RESPONSE}. The issuer is not known from the endpoint,
   * and is not checked.
   *
   * @param endpoint the fetch endpoint
   * @param subject the entity the statement is about
   * @return the Subordinate Statement
   * @throws FederationFetchException if the statement cannot be fetched, or is about another entity
   */
  @NonNull SubordinateStatementJwt fetch(final @NonNull URI endpoint, final @NonNull EntityID subject)
      throws FederationFetchException;

  /**
   * Fetches the Subordinate Statement about an entity from its superior. The {@code federation_fetch_endpoint} is read
   * from the superior's Entity Configuration, which is fetched and not validated. The default implementation fetches
   * it in the same cache mode as the call.
   *
   * @param superior the entity identifier of the superior
   * @param subject the entity the statement is about
   * @return the Subordinate Statement
   * @throws FederationFetchException if the statement cannot be fetched
   */
  default @NonNull SubordinateStatementJwt fetch(final @NonNull EntityID superior, final @NonNull EntityID subject)
      throws FederationFetchException {
    return this.fetch(this.entityConfiguration(superior), subject);
  }

  /**
   * Fetches the Subordinate Statement about an entity from its superior, at the {@code federation_fetch_endpoint} of
   * the given Entity Configuration. The statement must be issued by the superior, otherwise the call fails with
   * {@link FetchError.Type#INVALID_RESPONSE}.
   *
   * @param superior the Entity Configuration of the superior
   * @param subject the entity the statement is about
   * @return the Subordinate Statement
   * @throws FederationFetchException if the statement cannot be fetched, or is not issued by the superior about the
   *     subject
   */
  default @NonNull SubordinateStatementJwt fetch(final @NonNull EntityConfigurationJwt superior,
      final @NonNull EntityID subject) throws FederationFetchException {
    return FederationClientChecks.checkSubordinateIssuer(superior,
        this.fetch(FederationEndpoint.FETCH.getEndpointUri(superior), subject));
  }

  /**
   * Lists the immediate subordinates from a {@code federation_list_endpoint} (OpenID Federation 1.0, Section 8.2).
   *
   * @param endpoint the subordinate listing endpoint
   * @return the entity identifiers of the subordinates
   * @throws FederationFetchException if the listing cannot be fetched
   */
  default @NonNull List<EntityID> subordinateListing(final @NonNull URI endpoint) throws FederationFetchException {
    return this.subordinateListing(endpoint, SubordinateListingFilter.NONE);
  }

  /**
   * Lists the immediate subordinates from a {@code federation_list_endpoint} (OpenID Federation 1.0, Section 8.2).
   *
   * @param endpoint the subordinate listing endpoint
   * @param filter the filter parameters
   * @return the entity identifiers of the subordinates
   * @throws FederationFetchException if the listing cannot be fetched
   */
  @NonNull List<EntityID> subordinateListing(final @NonNull URI endpoint,
      final @NonNull SubordinateListingFilter filter) throws FederationFetchException;

  /**
   * Lists all immediate subordinates of an entity. The {@code federation_list_endpoint} is read from its Entity
   * Configuration, which is fetched and not validated.
   *
   * @param entityId the entity identifier of the intermediate or Trust Anchor
   * @return the entity identifiers of the subordinates
   * @throws FederationFetchException if the listing cannot be fetched
   */
  default @NonNull List<EntityID> subordinateListing(final @NonNull EntityID entityId)
      throws FederationFetchException {
    return this.subordinateListing(entityId, SubordinateListingFilter.NONE);
  }

  /**
   * Lists the immediate subordinates of an entity. The {@code federation_list_endpoint} is read from its Entity
   * Configuration, which is fetched and not validated. The default implementation fetches it in the same cache mode as
   * the call.
   *
   * @param entityId the entity identifier of the intermediate or Trust Anchor
   * @param filter the filter parameters
   * @return the entity identifiers of the subordinates
   * @throws FederationFetchException if the listing cannot be fetched
   */
  default @NonNull List<EntityID> subordinateListing(final @NonNull EntityID entityId,
      final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
    return this.subordinateListing(this.entityConfiguration(entityId), filter);
  }

  /**
   * Lists all immediate subordinates of an entity, at the {@code federation_list_endpoint} of the given Entity
   * Configuration.
   *
   * @param entityConfiguration the Entity Configuration of the intermediate or Trust Anchor
   * @return the entity identifiers of the subordinates
   * @throws FederationFetchException if the listing cannot be fetched
   */
  default @NonNull List<EntityID> subordinateListing(final @NonNull EntityConfigurationJwt entityConfiguration)
      throws FederationFetchException {
    return this.subordinateListing(entityConfiguration, SubordinateListingFilter.NONE);
  }

  /**
   * Lists the immediate subordinates of an entity, at the {@code federation_list_endpoint} of the given Entity
   * Configuration.
   *
   * @param entityConfiguration the Entity Configuration of the intermediate or Trust Anchor
   * @param filter the filter parameters
   * @return the entity identifiers of the subordinates
   * @throws FederationFetchException if the listing cannot be fetched
   */
  default @NonNull List<EntityID> subordinateListing(final @NonNull EntityConfigurationJwt entityConfiguration,
      final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
    return this.subordinateListing(FederationEndpoint.SUBORDINATE_LISTING.getEndpointUri(entityConfiguration), filter);
  }

  /**
   * Gets a trust mark from a {@code federation_trust_mark_endpoint} (OpenID Federation 1.0, Section 8.6). The trust
   * mark must have the requested subject and trust mark type, otherwise the call fails with
   * {@link FetchError.Type#INVALID_RESPONSE}. The issuer is not known from the endpoint,
   * and is not checked.
   *
   * @param endpoint the trust mark endpoint
   * @param trustMarkType the trust mark type
   * @param subject the entity the trust mark is issued to
   * @return the trust mark
   * @throws FederationFetchException if the trust mark cannot be fetched, or has another subject or type
   */
  @NonNull TrustMarkJwt trustMark(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @NonNull EntityID subject) throws FederationFetchException;

  /**
   * Gets a trust mark from a {@code federation_trust_mark_endpoint}, as {@link #trustMark(URI, String, EntityID)},
   * naming the issuer that publishes the endpoint, for example an endpoint taken from the issuer's resolved metadata.
   * The issuer is not checked; an implementation may use it to report the call. The default implementation ignores
   * it.
   *
   * @param endpoint the trust mark endpoint
   * @param issuer the issuer that publishes the endpoint
   * @param trustMarkType the trust mark type
   * @param subject the entity the trust mark is issued to
   * @return the trust mark
   * @throws FederationFetchException if the trust mark cannot be fetched, or has another subject or type
   */
  default @NonNull TrustMarkJwt trustMark(final @NonNull URI endpoint, final @NonNull EntityID issuer,
      final @NonNull String trustMarkType, final @NonNull EntityID subject) throws FederationFetchException {
    return this.trustMark(endpoint, trustMarkType, subject);
  }

  /**
   * Gets a trust mark from its issuer. The {@code federation_trust_mark_endpoint} is read from the issuer's Entity
   * Configuration, which is fetched and not validated. The default implementation fetches it in the same cache mode
   * as the call.
   *
   * @param issuer the entity identifier of the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param subject the entity the trust mark is issued to
   * @return the trust mark
   * @throws FederationFetchException if the trust mark cannot be fetched
   */
  default @NonNull TrustMarkJwt trustMark(final @NonNull EntityID issuer, final @NonNull String trustMarkType,
      final @NonNull EntityID subject) throws FederationFetchException {
    return this.trustMark(this.entityConfiguration(issuer), trustMarkType, subject);
  }

  /**
   * Gets a trust mark from its issuer, at the {@code federation_trust_mark_endpoint} of the given Entity
   * Configuration. The trust mark must be issued by that entity, otherwise the call fails with
   * {@link FetchError.Type#INVALID_RESPONSE}.
   *
   * @param issuer the Entity Configuration of the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param subject the entity the trust mark is issued to
   * @return the trust mark
   * @throws FederationFetchException if the trust mark cannot be fetched, or does not have the issuer, subject and
   *     type
   */
  default @NonNull TrustMarkJwt trustMark(final @NonNull EntityConfigurationJwt issuer,
      final @NonNull String trustMarkType, final @NonNull EntityID subject) throws FederationFetchException {
    return FederationClientChecks.checkTrustMarkIssuer(issuer,
        this.trustMark(FederationEndpoint.TRUST_MARK.getEndpointUri(issuer), trustMarkType, subject));
  }

  /**
   * Lists the entities that hold a trust mark, from a {@code federation_trust_mark_list_endpoint} (OpenID Federation
   * 1.0, Section 8.5).
   *
   * @param endpoint the trust marked entities listing endpoint
   * @param trustMarkType the trust mark type
   * @param subject an entity to limit the listing to, or {@code null}
   * @return the entity identifiers of the entities holding the trust mark
   * @throws FederationFetchException if the listing cannot be fetched
   */
  @NonNull List<EntityID> trustMarkedListing(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @Nullable EntityID subject) throws FederationFetchException;

  /**
   * Lists the entities that hold a trust mark of an issuer. The {@code federation_trust_mark_list_endpoint} is read
   * from the issuer's Entity Configuration, which is fetched and not validated. The default implementation fetches it
   * in the same cache mode as the call.
   *
   * @param issuer the entity identifier of the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param subject an entity to limit the listing to, or {@code null}
   * @return the entity identifiers of the entities holding the trust mark
   * @throws FederationFetchException if the listing cannot be fetched
   */
  default @NonNull List<EntityID> trustMarkedListing(final @NonNull EntityID issuer,
      final @NonNull String trustMarkType, final @Nullable EntityID subject) throws FederationFetchException {
    return this.trustMarkedListing(this.entityConfiguration(issuer), trustMarkType, subject);
  }

  /**
   * Lists the entities that hold a trust mark of an issuer, at the {@code federation_trust_mark_list_endpoint} of the
   * given Entity Configuration.
   *
   * @param issuer the Entity Configuration of the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param subject an entity to limit the listing to, or {@code null}
   * @return the entity identifiers of the entities holding the trust mark
   * @throws FederationFetchException if the listing cannot be fetched
   */
  default @NonNull List<EntityID> trustMarkedListing(final @NonNull EntityConfigurationJwt issuer,
      final @NonNull String trustMarkType, final @Nullable EntityID subject) throws FederationFetchException {
    return this.trustMarkedListing(FederationEndpoint.TRUST_MARKED_LISTING.getEndpointUri(issuer), trustMarkType,
        subject);
  }

  /**
   * Gets the status of a trust mark from a {@code federation_trust_mark_status_endpoint} (OpenID Federation 1.0,
   * Section 8.4). The request is a form POST.
   *
   * @param endpoint the trust mark status endpoint
   * @param trustMark the trust mark
   * @return the trust mark status response
   * @throws FederationFetchException if the status cannot be fetched
   */
  @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull URI endpoint,
      final @NonNull TrustMarkJwt trustMark) throws FederationFetchException;

  /**
   * Gets the status of a trust mark from a {@code federation_trust_mark_status_endpoint}, as
   * {@link #trustMarkStatus(URI, TrustMarkJwt)}, naming the issuer that publishes the endpoint, for example an
   * endpoint taken from the issuer's resolved metadata. The issuer is not checked; an implementation may use it to
   * report the call. The default implementation ignores it.
   *
   * @param endpoint the trust mark status endpoint
   * @param issuer the issuer that publishes the endpoint
   * @param trustMark the trust mark
   * @return the trust mark status response
   * @throws FederationFetchException if the status cannot be fetched
   */
  default @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull URI endpoint,
      final @NonNull EntityID issuer, final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
    return this.trustMarkStatus(endpoint, trustMark);
  }

  /**
   * Gets the status of a trust mark from its issuer, the {@code iss} of the trust mark. The
   * {@code federation_trust_mark_status_endpoint} is read from the issuer's Entity Configuration, which is fetched and
   * not validated. The default implementation fetches it in the same cache mode as the call.
   *
   * @param trustMark the trust mark
   * @return the trust mark status response
   * @throws FederationFetchException if the status cannot be fetched
   */
  default @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull TrustMarkJwt trustMark)
      throws FederationFetchException {
    return this.trustMarkStatus(this.entityConfiguration(trustMark.getIssuer()), trustMark);
  }

  /**
   * Gets the status of a trust mark at the {@code federation_trust_mark_status_endpoint} of the given Entity
   * Configuration, which must be that of the issuer of the trust mark.
   *
   * @param issuer the Entity Configuration of the trust mark issuer
   * @param trustMark the trust mark
   * @return the trust mark status response
   * @throws FederationFetchException if the status cannot be fetched
   * @throws IllegalArgumentException if the Entity Configuration is not that of the issuer of the trust mark
   */
  default @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull EntityConfigurationJwt issuer,
      final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
    FederationClientChecks.checkStatusIssuer(issuer, trustMark);
    return this.trustMarkStatus(FederationEndpoint.TRUST_MARK_STATUS.getEndpointUri(issuer), trustMark);
  }

  /**
   * Resolves an entity at a {@code federation_resolve_endpoint} (OpenID Federation 1.0, Section 8.3). The response
   * must be about the requested subject, otherwise the call fails with
   * {@link FetchError.Type#INVALID_RESPONSE}. The other claims of the response are not
   * checked.
   *
   * @param endpoint the resolve endpoint
   * @param subject the entity to resolve
   * @param trustAnchors the Trust Anchors to resolve against, at least one
   * @param entityTypes the Entity Types to resolve metadata for, empty for all
   * @return the resolve response
   * @throws FederationFetchException if the entity cannot be resolved, or the response is about another entity
   */
  @NonNull ResolveResponseJwt resolve(final @NonNull URI endpoint, final @NonNull EntityID subject,
      final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes)
      throws FederationFetchException;

  /**
   * Resolves an entity at a resolver. The {@code federation_resolve_endpoint} is read from the resolver's Entity
   * Configuration, which is fetched and not validated. The default implementation fetches it in the same cache mode
   * as the call.
   *
   * @param resolver the entity identifier of the resolver
   * @param subject the entity to resolve
   * @param trustAnchors the Trust Anchors to resolve against, at least one
   * @param entityTypes the Entity Types to resolve metadata for, empty for all
   * @return the resolve response
   * @throws FederationFetchException if the entity cannot be resolved
   */
  default @NonNull ResolveResponseJwt resolve(final @NonNull EntityID resolver, final @NonNull EntityID subject,
      final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes)
      throws FederationFetchException {
    return this.resolve(this.entityConfiguration(resolver), subject, trustAnchors, entityTypes);
  }

  /**
   * Resolves an entity at the {@code federation_resolve_endpoint} of the given Entity Configuration.
   *
   * @param resolver the Entity Configuration of the resolver
   * @param subject the entity to resolve
   * @param trustAnchors the Trust Anchors to resolve against, at least one
   * @param entityTypes the Entity Types to resolve metadata for, empty for all
   * @return the resolve response
   * @throws FederationFetchException if the entity cannot be resolved
   */
  default @NonNull ResolveResponseJwt resolve(final @NonNull EntityConfigurationJwt resolver,
      final @NonNull EntityID subject, final @NonNull List<EntityID> trustAnchors,
      final @NonNull List<EntityType> entityTypes) throws FederationFetchException {
    return this.resolve(FederationEndpoint.RESOLVE.getEndpointUri(resolver), subject, trustAnchors, entityTypes);
  }

  /**
   * Gets the historical keys of an entity from a {@code federation_historical_keys_endpoint} (OpenID Federation 1.0,
   * Section 8.7). The response is not checked against an entity, since only the endpoint is given; compare its
   * {@code iss} with the entity that publishes the endpoint.
   *
   * @param endpoint the historical keys endpoint
   * @return the historical keys response
   * @throws FederationFetchException if the keys cannot be fetched
   */
  @NonNull HistoricalKeysJwt historicalKeys(final @NonNull URI endpoint) throws FederationFetchException;

  /**
   * Gets the historical keys of an entity. The {@code federation_historical_keys_endpoint} is read from the entity's
   * Entity Configuration, which is fetched and not validated. The default implementation fetches it in the same cache
   * mode as the call. The {@code iss} of the response must be the entity.
   *
   * @param entityId the entity identifier
   * @return the historical keys response
   * @throws FederationFetchException if the keys cannot be fetched, or the response is from another entity
   */
  default @NonNull HistoricalKeysJwt historicalKeys(final @NonNull EntityID entityId) throws FederationFetchException {
    return this.historicalKeys(this.entityConfiguration(entityId));
  }

  /**
   * Gets the historical keys of an entity, at the {@code federation_historical_keys_endpoint} of the given Entity
   * Configuration. The {@code iss} of the response must be the subject of the Entity Configuration.
   *
   * @param entityConfiguration the Entity Configuration of the entity
   * @return the historical keys response
   * @throws FederationFetchException if the keys cannot be fetched, or the response is from another entity
   */
  default @NonNull HistoricalKeysJwt historicalKeys(final @NonNull EntityConfigurationJwt entityConfiguration)
      throws FederationFetchException {
    return FederationClientChecks.checkHistoricalKeysIssuer(entityConfiguration,
        this.historicalKeys(FederationEndpoint.HISTORICAL_KEYS.getEndpointUri(entityConfiguration)));
  }

  /**
   * Gives a client that makes the same calls, with the same cache and HTTP client, but where every call uses the given
   * cache mode instead of the default mode of its endpoint.
   *
   * @param cacheMode the cache mode
   * @return the client
   */
  @NonNull FederationClient withCacheMode(final @NonNull CacheMode cacheMode);

}
