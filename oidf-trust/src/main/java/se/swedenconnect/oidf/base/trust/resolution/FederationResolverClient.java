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
package se.swedenconnect.oidf.base.trust.resolution;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.trust.EntityTrust;

import java.util.List;
import java.util.Objects;

/**
 * Resolves entities through a federation resolver (OpenID Federation 1.0, Section 8.3).
 * <p>
 * The resolver is called through the {@link FederationClient}, which reads the resolve endpoint from the resolver's
 * Entity Configuration and caches the response until its {@code exp}. Each response is checked: its {@code typ}, its
 * signature with the resolver's keys (see {@link ResolverTrustManager}), that it was not issued in the future and has
 * not expired, that its {@code iss} is the resolver, and that its {@code sub} is the requested entity. The contents of
 * the response, its trust chain and trust marks, are taken on the resolver's word.
 * </p>
 * <p>
 * There is no fallback to local resolution when the resolver fails. A caller that wants one can resolve the entity
 * with {@link EntityResolver}.
 * </p>
 *
 * @author Martin Lindström
 */
public class FederationResolverClient {

  /** Logger. */
  private static final Logger log = LoggerFactory.getLogger(FederationResolverClient.class);

  /** The federation client. */
  private final FederationClient client;

  /** Knows the keys of the resolvers. */
  private final ResolverTrustManager trustManager;

  /**
   * Constructor.
   *
   * @param client the federation client that the resolver is called through
   * @param trustManager knows the keys that the resolvers sign their responses with
   */
  public FederationResolverClient(final @NonNull FederationClient client,
      final @NonNull ResolverTrustManager trustManager) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.trustManager = Objects.requireNonNull(trustManager, "trustManager must not be null");
  }

  /**
   * Resolves an entity through a federation resolver.
   *
   * @param resolver the entity identifier of the resolver
   * @param subject the entity to resolve
   * @param trustAnchor the Trust Anchor to resolve against
   * @param entityTypes the Entity Types to resolve metadata for, empty for all
   * @param entityTrust the trusted entities of the context, used to trust the resolver's keys
   * @return the resolved entity
   * @throws FederationFetchException if the resolver cannot be called or answers with an error
   * @throws FederationValidationException if the response is rejected
   */
  public @NonNull ResolvedEntity resolve(final @NonNull EntityID resolver, final @NonNull EntityID subject,
      final @NonNull EntityID trustAnchor, final @NonNull List<EntityType> entityTypes,
      final @NonNull EntityTrust entityTrust) throws FederationFetchException, FederationValidationException {
    Objects.requireNonNull(resolver, "resolver must not be null");
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(trustAnchor, "trustAnchor must not be null");
    Objects.requireNonNull(entityTypes, "entityTypes must not be null");
    Objects.requireNonNull(entityTrust, "entityTrust must not be null");

    final ResolveResponseJwt response = this.client.resolve(resolver, subject, List.of(trustAnchor), entityTypes);
    if (!resolver.equals(response.getIssuer())) {
      log.warn("The resolve response for {} from {} has iss {}", subject, resolver, response.getIssuer());
      throw new FederationValidationException("The resolve response from %s has iss %s"
          .formatted(resolver, response.getIssuer()));
    }
    if (!subject.equals(response.getSubject())) {
      log.warn("The resolve response for {} from {} has sub {}", subject, resolver, response.getSubject());
      throw new FederationValidationException("The resolve response for %s from %s has sub %s"
          .formatted(subject, resolver, response.getSubject()));
    }
    this.trustManager.verify(response, resolver, trustAnchor, entityTrust);
    final ResolvedEntity entity = ResolvedEntity.of(response);
    log.debug("Resolved {} through {}", entity, resolver);
    return entity;
  }

}
