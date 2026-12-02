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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;

import java.time.Instant;
import java.util.Objects;

/**
 * Published by the peer registry when a status check finds that a trust mark held by a peer is no longer active,
 * and removes it.
 *
 * @author Martin Lindström
 */
public class PeerTrustMarkInactiveEvent extends PeerEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_peer_trust_mark_inactive";

  /** The trust mark. */
  private final TrustMarkJwt trustMark;

  /** The status the issuer gave. */
  private final String status;

  /**
   * Constructor.
   *
   * @param time when the change was made
   * @param entityType the Entity Type of the source
   * @param record the new record
   * @param trustMark the trust mark
   * @param status the status the issuer gave
   */
  public PeerTrustMarkInactiveEvent(final @NonNull Instant time, final @NonNull EntityType entityType,
      final @NonNull PeerRecord<?> record, final @NonNull TrustMarkJwt trustMark, final @NonNull String status) {
    super(time, entityType, record);
    this.trustMark = Objects.requireNonNull(trustMark, "trustMark must not be null");
    this.status = Objects.requireNonNull(status, "status must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the trust mark.
   *
   * @return the trust mark
   */
  public @NonNull TrustMarkJwt getTrustMark() {
    return this.trustMark;
  }

  /**
   * Gets the status the issuer gave, for example {@code revoked}.
   *
   * @return the status
   */
  public @NonNull String getStatus() {
    return this.status;
  }

}
