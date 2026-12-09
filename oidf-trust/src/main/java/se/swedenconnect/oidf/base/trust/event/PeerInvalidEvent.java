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
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;

import java.time.Instant;
import java.util.Objects;

/**
 * Published by the peer registry when a peer becomes invalid, also when it is invalid when it is first resolved.
 *
 * @author Martin Lindström
 */
public class PeerInvalidEvent extends PeerEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_peer_invalid";

  /** Why the peer is invalid. */
  private final String reason;

  /**
   * Constructor.
   *
   * @param time when the change was made
   * @param entityType the Entity Type of the source
   * @param record the new record
   * @param reason why the peer is invalid
   */
  public PeerInvalidEvent(final @NonNull Instant time, final @NonNull EntityType entityType,
      final @NonNull PeerRecord record, final @NonNull String reason) {
    super(time, entityType, record);
    this.reason = Objects.requireNonNull(reason, "reason must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets why the peer is invalid.
   *
   * @return the reason
   */
  public @NonNull String getReason() {
    return this.reason;
  }

  /**
   * Gets the error code of why the peer is invalid: the code of the record, or
   * {@link se.swedenconnect.oidf.base.ErrorCodes#GENERAL} if it has none, for example when the application's validator
   * rejected the peer.
   *
   * @return the error code
   */
  public @NonNull String getErrorCode() {
    return Objects.requireNonNullElse(this.getRecord().getErrorCode(), ErrorCodes.GENERAL);
  }

}
