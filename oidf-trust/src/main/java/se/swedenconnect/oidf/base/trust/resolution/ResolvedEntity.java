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
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.TrustChain;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * The result of resolving an entity: its trust chain, its resolved metadata and its valid trust marks. It is
 * created by {@link EntityResolver}.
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

  /**
   * Constructor.
   *
   * @param trustChain the validated trust chain
   * @param metadata the resolved metadata
   * @param trustMarks the valid trust marks
   */
  ResolvedEntity(final @NonNull TrustChain trustChain, final @NonNull ResolvedMetadata metadata,
      final @NonNull List<TrustMarkJwt> trustMarks) {
    this.trustChain = Objects.requireNonNull(trustChain, "trustChain must not be null");
    this.metadata = Objects.requireNonNull(metadata, "metadata must not be null");
    this.trustMarks = List.copyOf(Objects.requireNonNull(trustMarks, "trustMarks must not be null"));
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
   * Gets the validated trust chain that the entity was resolved with.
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
   * @return the trust marks, may be empty
   */
  public @NonNull List<TrustMarkJwt> getTrustMarks() {
    return this.trustMarks;
  }

  /**
   * Gets the time the resolution expires: the expiration time of the trust chain (OpenID Federation 1.0, Section
   * 10.4).
   *
   * @return the expiration time
   */
  public @NonNull Instant getExpirationTime() {
    return this.trustChain.getExpirationTime();
  }

  /**
   * Gives the subject and the trust chain, for logging.
   */
  @Override
  public @NonNull String toString() {
    return "ResolvedEntity[%s, %s, %d trust mark(s)]".formatted(this.getSubject(), this.trustChain,
        this.trustMarks.size());
  }

}
