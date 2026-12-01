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
package se.swedenconnect.oidf.base.trust.peer.discovery;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;

import java.util.Objects;
import java.util.Set;

/**
 * The result of a {@link PeerDiscovery}.
 *
 * @author Martin Lindström
 */
public final class PeerDiscoveryResult {

  /** The entities found. */
  private final Set<EntityID> entityIds;

  /** Whether every call succeeded. */
  private final boolean complete;

  /**
   * Constructor.
   *
   * @param entityIds the entities found
   * @param complete whether every call succeeded, so that an entity that was not found is not listed
   */
  public PeerDiscoveryResult(final @NonNull Set<EntityID> entityIds, final boolean complete) {
    this.entityIds = Set.copyOf(Objects.requireNonNull(entityIds, "entityIds must not be null"));
    this.complete = complete;
  }

  /**
   * Gets the entities found.
   *
   * @return the entity identifiers
   */
  public @NonNull Set<EntityID> getEntityIds() {
    return this.entityIds;
  }

  /**
   * Tells whether every call succeeded, so that an entity that was not found is not listed.
   *
   * @return whether the result is complete
   */
  public boolean isComplete() {
    return this.complete;
  }

}
