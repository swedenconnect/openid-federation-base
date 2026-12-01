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
package se.swedenconnect.oidf.base.trust.peer.resolve;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerSource;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;

import java.util.List;

/**
 * Resolves a peer of the {@link FederationPeerSource} against one Trust Anchor, and tells "the federation says no"
 * from "we could not find out". The library has {@link LocalPeerResolver} for local resolution and
 * {@link ResolverPeerResolver} for a federation resolver.
 *
 * @author Martin Lindström
 */
public interface PeerResolver {

  /**
   * Resolves a peer.
   *
   * @param subject the entity to resolve
   * @param trustAnchor the Trust Anchor to resolve against
   * @param entityType the Entity Type of the registry's peers
   * @param knownPath a path from the Trust Anchor down to the subject's immediate superior, to try first, or
   *     {@code null}; a resolver that cannot use it ignores it
   * @return the resolved entity, or {@code null} if the federation does not know the entity under the Trust Anchor
   * @throws PeerResolutionException if it could not be found out, for example because a service could not be reached
   */
  @Nullable ResolvedEntity resolve(final @NonNull EntityID subject, final @NonNull EntityID trustAnchor,
      final @NonNull EntityType entityType, final @Nullable List<EntityID> knownPath)
      throws PeerResolutionException;

}
