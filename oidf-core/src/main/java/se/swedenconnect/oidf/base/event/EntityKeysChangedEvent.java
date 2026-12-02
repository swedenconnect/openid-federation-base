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
package se.swedenconnect.oidf.base.event;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * Published by the federation client when a newly fetched Entity Configuration of an entity has other Federation
 * Entity Keys than the cached one it replaces. It is only published when the Entity Configuration endpoint uses the
 * cache, since there is otherwise nothing to compare with.
 *
 * @author Martin Lindström
 */
public class EntityKeysChangedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_entity_keys_changed";

  /** The entity. */
  private final EntityID entityId;

  /** The key identifiers before. */
  private final Set<String> previousKeyIds;

  /** The key identifiers now. */
  private final Set<String> keyIds;

  /**
   * Constructor.
   *
   * @param time when the new Entity Configuration was fetched
   * @param entityId the entity
   * @param previousKeyIds the key identifiers of the cached Entity Configuration
   * @param keyIds the key identifiers of the new Entity Configuration
   */
  public EntityKeysChangedEvent(final @NonNull Instant time, final @NonNull EntityID entityId,
      final @NonNull Set<String> previousKeyIds, final @NonNull Set<String> keyIds) {
    super(time);
    this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
    this.previousKeyIds = Set.copyOf(Objects.requireNonNull(previousKeyIds, "previousKeyIds must not be null"));
    this.keyIds = Set.copyOf(Objects.requireNonNull(keyIds, "keyIds must not be null"));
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
  public @NonNull EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Gets the key identifiers of the cached Entity Configuration that was replaced.
   *
   * @return the key identifiers
   */
  public @NonNull Set<String> getPreviousKeyIds() {
    return this.previousKeyIds;
  }

  /**
   * Gets the key identifiers of the new Entity Configuration.
   *
   * @return the key identifiers
   */
  public @NonNull Set<String> getKeyIds() {
    return this.keyIds;
  }

}
