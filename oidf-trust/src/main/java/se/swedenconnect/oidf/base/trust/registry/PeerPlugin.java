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
package se.swedenconnect.oidf.base.trust.registry;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;

/**
 * Changes the metadata and trust mark types of a federation peer, for example to add display names from a local
 * catalogue, or to assign a local trust mark type to the peers on an approval list.
 * <p>
 * A plugin never edits stored data. It is a function from the data as resolved to the effective data, and runs again
 * each time the resolved data changes: at resolution, at renewal, and when the application asks for the plugins to be
 * applied again. A change made by a plugin therefore survives every renewal, while the fields it does not touch follow
 * the peer's own updates. Plugins run in their configured order, each getting the result of the one before.
 * </p>
 * <p>
 * The trust mark types a plugin assigns have no trust mark JWT, and are never taken for verified trust marks. Plugins
 * apply to federation peers only.
 * </p>
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface PeerPlugin {

  /**
   * Gives the effective metadata and assigned trust mark types of a peer.
   *
   * @param entityId the entity identifier of the peer
   * @param resolved the peer as resolved
   * @param current the effective data so far: the resolved metadata and no assigned types for the first plugin, and the
   *     result of the plugin before for the others
   * @return the effective data
   */
  @NonNull PeerChanges apply(final @NonNull EntityID entityId, final @NonNull ResolvedEntity resolved,
      final @NonNull PeerChanges current);

}
