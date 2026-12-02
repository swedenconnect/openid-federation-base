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

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * Published by the trust chain builder when it stops building because the request limit is reached.
 *
 * @author Martin Lindström
 */
public class TrustChainRequestLimitEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_trust_chain_request_limit";

  /** The entity the chains were built for. */
  private final EntityID subject;

  /** The Trust Anchors. */
  private final Set<EntityID> trustAnchors;

  /** The number of chains found before the build stopped. */
  private final int chainsFound;

  /**
   * Constructor.
   *
   * @param time when the build stopped
   * @param subject the entity the chains were built for
   * @param trustAnchors the Trust Anchors
   * @param chainsFound the number of chains found before the build stopped
   */
  public TrustChainRequestLimitEvent(final @NonNull Instant time, final @NonNull EntityID subject,
      final @NonNull Set<EntityID> trustAnchors, final int chainsFound) {
    super(time);
    this.subject = Objects.requireNonNull(subject, "subject must not be null");
    this.trustAnchors = Set.copyOf(Objects.requireNonNull(trustAnchors, "trustAnchors must not be null"));
    this.chainsFound = chainsFound;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the entity the chains were built for.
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
   * Gets the number of chains found before the build stopped.
   *
   * @return the number
   */
  public int getChainsFound() {
    return this.chainsFound;
  }

}
