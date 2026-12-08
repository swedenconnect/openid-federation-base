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
package se.swedenconnect.oidf.base.spring.autoconfigure.peer;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.trust.peer.PeerDataCodec;
import se.swedenconnect.oidf.base.trust.peer.PeerPlugin;
import se.swedenconnect.oidf.base.trust.peer.PeerValidator;
import se.swedenconnect.oidf.base.trust.peer.store.PeerStore;

import java.util.List;

/**
 * Gives a peer registry in {@code oidf.peers.registries} what its configuration cannot express: the validator that
 * checks each peer and creates the application's data, the plugins, the codec for the data, and the store. The
 * application declares one bean per registry that needs it. The starter asks it when it creates the registry, so it
 * is an ordinary bean.
 *
 * @author Martin Lindström
 */
public interface PeerRegistryCustomizer {

  /**
   * Gets the name of the registry in {@code oidf.peers.registries}.
   *
   * @return the name
   */
  @NonNull String getRegistryName();

  /**
   * Gets the validator, which checks each peer and creates the application's data.
   *
   * @return the validator, or {@code null} to accept every peer without data
   */
  default @Nullable PeerValidator getValidator() {
    return null;
  }

  /**
   * Gets the plugins, which compute the effective metadata and the locally assigned trust mark types.
   *
   * @return the plugins, in the order they run
   */
  default @NonNull List<PeerPlugin> getPlugins() {
    return List.of();
  }

  /**
   * Gets the codec that stores the application's data in Redis or the cache file.
   *
   * @return the codec, or {@code null} if the records have no data
   */
  default @Nullable PeerDataCodec getDataCodec() {
    return null;
  }

  /**
   * Gets the store, for a registry with {@code store: other}.
   *
   * @return the store, or {@code null}
   */
  default @Nullable PeerStore getStore() {
    return null;
  }

}
