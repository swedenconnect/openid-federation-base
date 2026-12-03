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
import java.util.Set;

/**
 * Published by the peer registry when a valid or invalid peer stays in its state, but something about it has
 * changed. The times that change at every renewal do not count.
 *
 * @author Martin Lindström
 */
public class PeerUpdatedEvent extends PeerEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_peer_updated";

  /** What can change about a peer. */
  public enum Change {

    /** The effective metadata. */
    METADATA,

    /** The keys of the Entity Type. */
    KEYS,

    /** The trust mark types of the peer. */
    TRUST_MARKS,

    /** The reason for an invalid peer. */
    REASON
  }

  /** What changed. */
  private final Set<Change> changes;

  /**
   * Constructor.
   *
   * @param time when the change was made
   * @param entityType the Entity Type of the source
   * @param record the new record
   * @param changes what changed
   */
  public PeerUpdatedEvent(final @NonNull Instant time, final @NonNull EntityType entityType,
      final @NonNull PeerRecord<?> record, final @NonNull Set<Change> changes) {
    super(time, entityType, record);
    this.changes = Set.copyOf(Objects.requireNonNull(changes, "changes must not be null"));
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets what changed.
   *
   * @return the changes
   */
  public @NonNull Set<Change> getChanges() {
    return this.changes;
  }

}
