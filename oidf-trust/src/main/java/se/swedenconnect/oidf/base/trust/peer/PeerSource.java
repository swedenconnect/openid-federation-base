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
package se.swedenconnect.oidf.base.trust.peer;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Collection;

/**
 * A source of peers for the {@link PeerRegistry}: the federation ({@link FederationPeerSource}), configured peers
 * ({@link StaticPeerSource}), or a source that the application writes itself, for example on a database. A source
 * keeps its own peers and decides how they are kept up to date.
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public interface PeerSource<D> {

  /**
   * Gets the name of the source, which records from it carry, see {@link PeerRecord#getSource()}.
   *
   * @return the name
   */
  @NonNull String getName();

  /**
   * Gets the record of a peer.
   *
   * @param entityId the entity identifier
   * @return the record, or {@code null} if the source does not know the peer
   * @throws PeerRegistryException if the source fails, for example when a peer that is not held cannot be resolved
   */
  @Nullable PeerRecord<D> get(final @NonNull EntityID entityId) throws PeerRegistryException;

  /**
   * Gets the records of all peers the source holds now, without resolving peers. A source of configured peers fetches
   * the keys of the peers that have not been read before.
   *
   * @return the records
   */
  @NonNull Collection<PeerRecord<D>> getAll();

}
