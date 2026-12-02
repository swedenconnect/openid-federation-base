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
package se.swedenconnect.oidf.base.trust.event;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.trust.PathFailure;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Published by the trust chain builder when it finds no valid trust chain for an entity.
 *
 * @author Martin Lindström
 */
public class NoTrustChainEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_no_trust_chain";

  /** The entity. */
  private final EntityID subject;

  /** The Trust Anchors. */
  private final Set<EntityID> trustAnchors;

  /** The paths that were given up. */
  private final List<PathFailure> failures;

  /** Whether the request limit was reached. */
  private final boolean requestLimitReached;

  /**
   * Constructor.
   *
   * @param time when the build ended
   * @param subject the entity
   * @param trustAnchors the Trust Anchors
   * @param failures the paths that were given up
   * @param requestLimitReached whether the request limit was reached
   */
  public NoTrustChainEvent(final @NonNull Instant time, final @NonNull EntityID subject,
      final @NonNull Set<EntityID> trustAnchors, final @NonNull List<PathFailure> failures,
      final boolean requestLimitReached) {
    super(time);
    this.subject = Objects.requireNonNull(subject, "subject must not be null");
    this.trustAnchors = Set.copyOf(Objects.requireNonNull(trustAnchors, "trustAnchors must not be null"));
    this.failures = List.copyOf(Objects.requireNonNull(failures, "failures must not be null"));
    this.requestLimitReached = requestLimitReached;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the entity.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getSubject() {
    return this.subject;
  }

  /**
   * Gets the Trust Anchors.
   *
   * @return the entity identifiers
   */
  public @NonNull Set<EntityID> getTrustAnchors() {
    return this.trustAnchors;
  }

  /**
   * Gets the paths that were given up, with why.
   *
   * @return the failures
   */
  public @NonNull List<PathFailure> getFailures() {
    return this.failures;
  }

  /**
   * Tells whether the request limit was reached.
   *
   * @return whether the limit was reached
   */
  public boolean isRequestLimitReached() {
    return this.requestLimitReached;
  }

}
