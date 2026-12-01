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

import java.util.Collection;
import java.util.Set;

/**
 * Finds the entities that the federation source should hold, for example by listing the subordinates of an
 * Intermediate. The discovery job resolves the found entities that are not held. The library has
 * {@link #of(Collection)} for a fixed list, {@link ListingPeerDiscovery} and {@link TrustMarkedPeerDiscovery}, and
 * an application may write its own.
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface PeerDiscovery {

  /**
   * Finds entities. A failure is not thrown, but makes the result incomplete.
   *
   * @return the entities found, and whether every call succeeded
   */
  @NonNull PeerDiscoveryResult discover();

  /**
   * Gives a discovery of a fixed list of entities, which is always complete.
   *
   * @param entityIds the entity identifiers
   * @return the discovery
   */
  static @NonNull PeerDiscovery of(final @NonNull Collection<EntityID> entityIds) {
    final PeerDiscoveryResult result = new PeerDiscoveryResult(Set.copyOf(entityIds), true);
    return () -> result;
  }

}
