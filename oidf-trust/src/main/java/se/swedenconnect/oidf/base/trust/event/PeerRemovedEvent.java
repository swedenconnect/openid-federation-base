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
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;

import java.time.Instant;
import java.util.Objects;

/**
 * Published by the peer registry when a valid, invalid or retained peer is removed: it expired, the federation
 * no longer knows it, or the filter rejects it at resolution.
 *
 * @author Martin Lindström
 */
public class PeerRemovedEvent extends PeerEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_peer_removed";

  /** Why the peer was removed. */
  private final String reason;

  /**
   * Constructor.
   *
   * @param time when the change was made
   * @param entityType the Entity Type of the source
   * @param record the removed record
   * @param reason why the peer was removed
   */
  public PeerRemovedEvent(final @NonNull Instant time, final @NonNull EntityType entityType,
      final @NonNull PeerRecord<?> record, final @NonNull String reason) {
    super(time, entityType, record);
    this.reason = Objects.requireNonNull(reason, "reason must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets why the peer was removed.
   *
   * @return the reason
   */
  public @NonNull String getReason() {
    return this.reason;
  }

}
