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
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;

import java.time.Instant;
import java.util.Objects;

/**
 * The base class of the events of the peer registry. Each event holds the peer, the Entity Type of the registry's
 * federation source, and the record: the new one, or, for a removed peer, the one that was removed.
 *
 * @author Martin Lindström
 */
public abstract class PeerEvent extends FederationEvent {

  /** The Entity Type of the source. */
  private final EntityType entityType;

  /** The record. */
  private final PeerRecord<?> record;

  /**
   * Constructor.
   *
   * @param time when the change was made
   * @param entityType the Entity Type of the source
   * @param record the record: the new one, or the removed one for a removed peer
   */
  protected PeerEvent(final @NonNull Instant time, final @NonNull EntityType entityType,
      final @NonNull PeerRecord<?> record) {
    super(time);
    this.entityType = Objects.requireNonNull(entityType, "entityType must not be null");
    this.record = Objects.requireNonNull(record, "record must not be null");
  }

  /**
   * Gets the peer.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntityId() {
    return this.record.getEntityId();
  }

  /**
   * Gets the Entity Type of the source, which tells the registry apart when an application has one per type.
   *
   * @return the Entity Type
   */
  public @NonNull EntityType getEntityType() {
    return this.entityType;
  }

  /**
   * Gets the record: the new one, or, for a removed peer, the one that was removed.
   *
   * @return the record
   */
  public @NonNull PeerRecord<?> getRecord() {
    return this.record;
  }

  /**
   * Gives the name and the peer.
   */
  @Override
  public @NonNull String toString() {
    return "%s[%s]".formatted(this.getName(), this.getEntityId());
  }

}
