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

/**
 * Published by the trust mark collector when there is no issuer to ask for a trust mark type: the fetch policy names
 * none, and the Trust Anchor lists none. This is a configuration problem.
 *
 * @author Martin Lindström
 */
public class NoTrustMarkIssuerEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_no_trust_mark_issuer";

  /** The trust mark type. */
  private final String trustMarkType;

  /** The Trust Anchor. */
  private final EntityID trustAnchor;

  /**
   * Constructor.
   *
   * @param time when it was found
   * @param trustMarkType the trust mark type
   * @param trustAnchor the Trust Anchor
   */
  public NoTrustMarkIssuerEvent(final @NonNull Instant time, final @NonNull String trustMarkType,
      final @NonNull EntityID trustAnchor) {
    super(time);
    this.trustMarkType = Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    this.trustAnchor = Objects.requireNonNull(trustAnchor, "trustAnchor must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the trust mark type.
   *
   * @return the type
   */
  public @NonNull String getTrustMarkType() {
    return this.trustMarkType;
  }

  /**
   * Gets the Trust Anchor.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getTrustAnchor() {
    return this.trustAnchor;
  }

}
