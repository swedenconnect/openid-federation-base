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

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.event.FederationListener;

/**
 * Listener for the events of the peer registry. The events are made from the changes the federation source makes to
 * its records, after each change is stored, so that each change gives one event per deployment, also when nodes share
 * a store. Configured peers give no events.
 *
 * @author Martin Lindström
 */
public interface PeerRegistryListener extends FederationListener {

  /**
   * Called when a peer becomes valid that was not held before.
   *
   * @param event the event
   */
  default void onPeerAdded(final @NonNull PeerAddedEvent event) {
  }

  /**
   * Called when a peer becomes invalid.
   *
   * @param event the event
   */
  default void onPeerInvalid(final @NonNull PeerInvalidEvent event) {
  }

  /**
   * Called when an invalid peer becomes valid.
   *
   * @param event the event
   */
  default void onPeerValidAgain(final @NonNull PeerValidAgainEvent event) {
  }

  /**
   * Called when the federation no longer knows a held peer, and it is kept until it expires.
   *
   * @param event the event
   */
  default void onPeerRetained(final @NonNull PeerRetainedEvent event) {
  }

  /**
   * Called when a valid, invalid or retained peer is removed.
   *
   * @param event the event
   */
  default void onPeerRemoved(final @NonNull PeerRemovedEvent event) {
  }

  /**
   * Called when something about a valid or invalid peer has changed, but not its state.
   *
   * @param event the event
   */
  default void onPeerUpdated(final @NonNull PeerUpdatedEvent event) {
  }

  /**
   * Called when a status check finds a held trust mark no longer active, and removes it.
   *
   * @param event the event
   */
  default void onPeerTrustMarkInactive(final @NonNull PeerTrustMarkInactiveEvent event) {
  }

}
