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
package se.swedenconnect.oidf.base.trust.peer.store;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;

import java.util.Collection;
import java.util.function.UnaryOperator;

/**
 * Where the peer registry keeps the records of its federation peers. Peers of other sources are kept by their sources.
 * <p>
 * Every write goes through {@link #update(EntityID, UnaryOperator)}, which a store must make atomic, also when the
 * store is shared by several nodes: a change made by someone else between reading and writing a record must not be
 * lost. A record whose removal time has passed ({@link PeerRecord#isRemovable(java.time.Instant)}) is never handed
 * out, and may be removed by the store.
 * </p>
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public interface PeerStore<D> {

  /**
   * Gets a record.
   *
   * @param entityId the entity identifier
   * @return the record, or {@code null} if there is none or its removal time has passed
   */
  @Nullable PeerRecord<D> get(final @NonNull EntityID entityId);

  /**
   * Changes a record atomically. The function gets the current record, or {@code null} if there is none or its
   * removal time has passed, and gives the new record, or {@code null} to remove it. A store may call the function
   * more than once, if the record was changed by someone else meanwhile, so it must have no side effects.
   *
   * @param entityId the entity identifier
   * @param change gives the new record from the current one
   * @return the record that was replaced, as it was stored, and the new record, or {@code null} if the record was
   *     removed
   * @throws IllegalArgumentException if the function gives a record for another entity
   */
  @NonNull PeerUpdate<D> update(final @NonNull EntityID entityId,
      final @NonNull UnaryOperator<@Nullable PeerRecord<D>> change);

  /**
   * Removes a record. Does nothing if there is none.
   *
   * @param entityId the entity identifier
   */
  void remove(final @NonNull EntityID entityId);

  /**
   * Gets the entity identifiers of all records, for going through them. A record may have been changed or removed by
   * the time it is read with {@link #get(EntityID)}.
   *
   * @return the entity identifiers
   */
  @NonNull Collection<EntityID> getEntityIds();

  /**
   * Gets the lock that makes a background job of the registry run on one node at a time. Nodes that share the store
   * share the lock.
   *
   * @return the lock
   */
  @NonNull PeerJobLock getJobLock();

  /**
   * Writes changes that are not yet saved, for a store that saves its records somewhere else, such as a file. The
   * background methods of the registry call it after a run. The default does nothing.
   */
  default void flush() {
  }

}
