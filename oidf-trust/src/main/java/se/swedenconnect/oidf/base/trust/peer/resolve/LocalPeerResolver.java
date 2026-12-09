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
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.PathFailure;
import se.swedenconnect.oidf.base.trust.TrustChainBuildOptions;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;
import se.swedenconnect.oidf.base.trust.TrustedEntity;
import se.swedenconnect.oidf.base.trust.resolution.EntityResolutionException;
import se.swedenconnect.oidf.base.trust.resolution.EntityResolver;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;

import java.util.List;
import java.util.Objects;

/**
 * A {@link PeerResolver} that resolves peers locally with an {@link EntityResolver}.
 * <p>
 * The federation does not know the peer when no valid trust chain was found, or no chain's metadata could be resolved,
 * and every path was given up on the federation's own answer: an invalid statement, a broken constraint, or a fetch
 * answered with HTTP 404 or the error code {@code not_found}, as when the peer has no Entity Configuration or a
 * superior does not know it. When a fetch failed in another way, that path might have led to a valid chain, and when
 * the request limit was reached, the search did not finish; then it could not be found out.
 * </p>
 *
 * @author Martin Lindström
 */
public class LocalPeerResolver implements PeerResolver {

  /** The error code for an entity that is not known. */
  private static final String NOT_FOUND = "not_found";

  /** The entity resolver. */
  private final EntityResolver resolver;

  /** The trusted entities. */
  private final EntityTrust entityTrust;

  /**
   * Constructor.
   *
   * @param resolver the entity resolver
   * @param entityTrust the trusted entities, which must include the Trust Anchors that peers are resolved against
   */
  public LocalPeerResolver(final @NonNull EntityResolver resolver, final @NonNull EntityTrust entityTrust) {
    this.resolver = Objects.requireNonNull(resolver, "resolver must not be null");
    this.entityTrust = Objects.requireNonNull(entityTrust, "entityTrust must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @Nullable ResolvedEntity resolve(final @NonNull EntityID subject, final @NonNull EntityID trustAnchor,
      final @NonNull EntityType entityType, final @Nullable List<EntityID> knownPath)
      throws PeerResolutionException {
    final TrustedEntity anchor = this.entityTrust.getTrustedEntity(trustAnchor);
    if (anchor == null) {
      throw new PeerResolutionException(TrustErrorCodes.NO_TRUST_CHAIN,
          "The Trust Anchor %s is not one of the trusted entities of '%s'"
          .formatted(trustAnchor, this.entityTrust.getName()), null);
    }
    final EntityTrust trust = EntityTrust.of(this.entityTrust.getName(), anchor);
    TrustChainBuildOptions options = this.resolver.buildOptions(trust);
    if (knownPath != null && !knownPath.isEmpty() && trustAnchor.equals(knownPath.getFirst())) {
      options = options.withKnownPaths(List.of(knownPath));
    }
    try {
      return this.resolver.resolve(subject, trust, options);
    }
    catch (final EntityResolutionException e) {
      if (e.isRequestLimitReached() || e.getPathFailures().stream().anyMatch(LocalPeerResolver::failedFetch)) {
        throw new PeerResolutionException(e.getErrorCode(),
            "It could not be found out whether %s can be resolved under %s: %s"
            .formatted(subject, trustAnchor, e.getMessage()), e);
      }
      return null;
    }
  }

  /**
   * Tells whether a path was given up because a fetch failed, and not because the federation answered that it does
   * not know the entity.
   *
   * @param failure the path failure
   * @return whether the fetch failed
   */
  private static boolean failedFetch(final @NonNull PathFailure failure) {
    if (failure.getReason() != PathFailure.Reason.FETCH_FAILED) {
      return false;
    }
    final FetchError error = failure.getFetchError();
    if (error == null) {
      return true;
    }
    final Integer status = error.httpStatus();
    return !(status != null && status == 404 || NOT_FOUND.equals(error.errorCode()));
  }

}
