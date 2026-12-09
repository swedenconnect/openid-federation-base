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
package se.swedenconnect.oidf.base.trust.peer.resolve;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.resolution.FederationResolverClient;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;

import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * A {@link PeerResolver} that resolves peers through a federation resolver with a {@link FederationResolverClient}.
 * <p>
 * The federation does not know the peer when the resolver answers HTTP 404, or one of the error codes
 * {@code not_found}, {@code invalid_subject}, {@code invalid_trust_chain} and {@code invalid_metadata} (OpenID
 * Federation 1.0, Section 8.9): the resolver answered about the peer. Every other error, such as one that points at
 * the request or the setup ({@code invalid_trust_anchor}, {@code invalid_issuer}, {@code invalid_request}), an outage,
 * or a response that fails the checks, means that it could not be found out. A known path is not used.
 * </p>
 *
 * @author Martin Lindström
 */
public class ResolverPeerResolver implements PeerResolver {

  /** The error codes that mean that the federation does not know the peer. */
  private static final Set<String> NOT_FOUND_CODES =
      Set.of("not_found", "invalid_subject", "invalid_trust_chain", "invalid_metadata");

  /** The resolver client. */
  private final FederationResolverClient client;

  /** The entity identifier of the federation resolver. */
  private final EntityID resolver;

  /** The trusted entities, used to trust the resolver's keys. */
  private final EntityTrust entityTrust;

  /**
   * Constructor.
   *
   * @param client the resolver client
   * @param resolver the entity identifier of the federation resolver
   * @param entityTrust the trusted entities, used to trust the resolver's keys
   */
  public ResolverPeerResolver(final @NonNull FederationResolverClient client, final @NonNull EntityID resolver,
      final @NonNull EntityTrust entityTrust) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.resolver = Objects.requireNonNull(resolver, "resolver must not be null");
    this.entityTrust = Objects.requireNonNull(entityTrust, "entityTrust must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @Nullable ResolvedEntity resolve(final @NonNull EntityID subject, final @NonNull EntityID trustAnchor,
      final @NonNull EntityType entityType, final @Nullable List<EntityID> knownPath)
      throws PeerResolutionException {
    try {
      return this.client.resolve(this.resolver, subject, trustAnchor, List.of(entityType), this.entityTrust);
    }
    catch (final FederationFetchException e) {
      final FetchError error = e.getError();
      final Integer status = error.httpStatus();
      if (status != null && status == 404 || error.errorCode() != null && NOT_FOUND_CODES.contains(error.errorCode())) {
        return null;
      }
      throw new PeerResolutionException(e.getErrorCode(), "The resolver %s could not resolve %s under %s: %s"
          .formatted(this.resolver, subject, trustAnchor, e.getMessage()), e);
    }
    catch (final FederationValidationException e) {
      throw new PeerResolutionException(e.getErrorCode(),
          "The response of the resolver %s about %s could not be trusted: %s"
          .formatted(this.resolver, subject, e.getMessage()), e);
    }
  }

}
