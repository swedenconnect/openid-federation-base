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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * The result of resolving an entity: its trust chain, its resolved metadata and its valid trust marks. It is
 * created by {@link EntityResolver} when the entity is resolved locally, and from the response of a federation
 * resolver with {@link #of(ResolveResponseJwt)}.
 *
 * @author Martin Lindström
 */
public final class ResolvedEntity {

  /** The trust chain. */
  private final TrustChain trustChain;

  /** The resolved metadata. */
  private final ResolvedMetadata metadata;

  /** The valid trust marks. */
  private final List<TrustMarkJwt> trustMarks;

  /** The response of the federation resolver, or {@code null} if the entity was resolved locally. */
  private final @Nullable ResolveResponseJwt resolveResponse;

  /**
   * Constructor for an entity that was resolved locally.
   *
   * @param trustChain the validated trust chain
   * @param metadata the resolved metadata
   * @param trustMarks the valid trust marks
   */
  ResolvedEntity(final @NonNull TrustChain trustChain, final @NonNull ResolvedMetadata metadata,
      final @NonNull List<TrustMarkJwt> trustMarks) {
    this(trustChain, metadata, trustMarks, null);
  }

  /**
   * Constructor.
   *
   * @param trustChain the trust chain
   * @param metadata the resolved metadata
   * @param trustMarks the valid trust marks
   * @param resolveResponse the response of the federation resolver, or {@code null} if the entity was resolved
   *     locally
   */
  private ResolvedEntity(final @NonNull TrustChain trustChain, final @NonNull ResolvedMetadata metadata,
      final @NonNull List<TrustMarkJwt> trustMarks, final @Nullable ResolveResponseJwt resolveResponse) {
    this.trustChain = Objects.requireNonNull(trustChain, "trustChain must not be null");
    this.metadata = Objects.requireNonNull(metadata, "metadata must not be null");
    this.trustMarks = List.copyOf(Objects.requireNonNull(trustMarks, "trustMarks must not be null"));
    this.resolveResponse = resolveResponse;
  }

  /**
   * Creates a resolved entity from the response of a federation resolver (OpenID Federation 1.0, Section 8.3.2). The
   * trust chain, metadata and trust marks are taken from the response as they are; the response must already have
   * been checked, and nothing in it is validated here.
   *
   * @param response the resolve response
   * @return the resolved entity
   * @throws FederationValidationException if the {@code trust_chain} claim of the response does not form a trust
   *     chain for the subject of the response
   */
  public static @NonNull ResolvedEntity of(final @NonNull ResolveResponseJwt response)
      throws FederationValidationException {
    Objects.requireNonNull(response, "response must not be null");
    final TrustChain trustChain;
    try {
      trustChain = TrustChain.of(response.getTrustChain());
    }
    catch (final IllegalArgumentException e) {
      throw new FederationValidationException(TrustErrorCodes.INVALID_RESOLVE_RESPONSE,
          "The trust_chain of the resolve response is not a trust chain: " + e.getMessage(), e);
    }
    if (!trustChain.getSubject().equals(response.getSubject())) {
      throw new FederationValidationException(TrustErrorCodes.INVALID_RESOLVE_RESPONSE,
          "The trust_chain of the resolve response is for %s, not for %s"
          .formatted(trustChain.getSubject(), response.getSubject()));
    }
    final List<TrustMarkJwt> trustMarks = response.getTrustMarks();
    return new ResolvedEntity(trustChain, new ResolvedMetadata(response.getClaimsSet().getMetadata()),
        trustMarks != null ? trustMarks : List.of(), response);
  }

  /**
   * Restores a resolved entity that was saved, for example by a store of the peer registry. Nothing is validated, so
   * the parts must come from an entity that was resolved before.
   *
   * @param trustChain the trust chain
   * @param metadata the resolved metadata
   * @param trustMarks the valid trust marks
   * @param resolveResponse the response of the federation resolver, or {@code null} if the entity was resolved
   *     locally
   * @return the resolved entity
   */
  public static @NonNull ResolvedEntity restore(final @NonNull TrustChain trustChain,
      final @NonNull ResolvedMetadata metadata, final @NonNull List<TrustMarkJwt> trustMarks,
      final @Nullable ResolveResponseJwt resolveResponse) {
    return new ResolvedEntity(trustChain, metadata, trustMarks, resolveResponse);
  }

  /**
   * Gets the entity identifier of the resolved entity.
   *
   * @return the subject of the trust chain
   */
  public @NonNull EntityID getSubject() {
    return this.trustChain.getSubject();
  }

  /**
   * Gets the trust chain that the entity was resolved with. For an entity resolved locally, the chain has been
   * validated. For an entity resolved by a federation resolver, it is the chain of the response, taken on the
   * resolver's word.
   *
   * @return the trust chain
   */
  public @NonNull TrustChain getTrustChain() {
    return this.trustChain;
  }

  /**
   * Gets the resolved metadata.
   *
   * @return the metadata
   */
  public @NonNull ResolvedMetadata getMetadata() {
    return this.metadata;
  }

  /**
   * Gets the valid trust marks of the entity.
   *
   * @return the trust marks, which may be empty
   */
  public @NonNull List<TrustMarkJwt> getTrustMarks() {
    return this.trustMarks;
  }

  /**
   * Gets the response of the federation resolver that the entity was resolved by.
   *
   * @return the resolve response, or {@code null} if the entity was resolved locally
   */
  public @Nullable ResolveResponseJwt getResolveResponse() {
    return this.resolveResponse;
  }

  /**
   * Gets the time the resolution expires, when the entity must be resolved again. For an entity resolved by a
   * federation resolver, it is the {@code exp} of the response. For an entity resolved locally, it is the earliest
   * of the expiration time of the trust chain (OpenID Federation 1.0, Section 10.4) and the {@code exp} of the trust
   * marks, the same as a resolver gives (Section 8.3.2).
   *
   * @return the expiration time
   */
  public @NonNull Instant getExpirationTime() {
    if (this.resolveResponse != null) {
      return this.resolveResponse.getExpirationTime();
    }
    Instant expirationTime = this.trustChain.getExpirationTime();
    for (final TrustMarkJwt trustMark : this.trustMarks) {
      final Instant trustMarkExpirationTime = trustMark.getExpirationTime();
      if (trustMarkExpirationTime != null && trustMarkExpirationTime.isBefore(expirationTime)) {
        expirationTime = trustMarkExpirationTime;
      }
    }
    return expirationTime;
  }

  /**
   * Gives the subject and the trust chain, and the resolver if there is one, for logging.
   */
  @Override
  public @NonNull String toString() {
    return "ResolvedEntity[%s, %s, %d trust mark(s)%s]".formatted(this.getSubject(), this.trustChain,
        this.trustMarks.size(),
        this.resolveResponse != null ? ", resolved by " + this.resolveResponse.getIssuer() : "");
  }

}
