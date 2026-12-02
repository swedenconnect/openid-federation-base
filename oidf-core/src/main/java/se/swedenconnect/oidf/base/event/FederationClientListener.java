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

import org.jspecify.annotations.NonNull;

/**
 * Listener for the events of the federation client.
 *
 * @author Martin Lindström
 */
public interface FederationClientListener extends FederationListener {

  /**
   * Called after every call the client makes to a federation service.
   *
   * @param event the event
   */
  default void onServiceCall(final @NonNull FederationServiceCallEvent event) {
  }

  /**
   * Called when a fetch or a refresh failed, and the client gave a cached value instead.
   *
   * @param event the event
   */
  default void onStaleValueUsed(final @NonNull StaleValueUsedEvent event) {
  }

  /**
   * Called when a newly fetched Entity Configuration has other Federation Entity Keys than the cached one it replaces.
   *
   * @param event the event
   */
  default void onEntityKeysChanged(final @NonNull EntityKeysChangedEvent event) {
  }

}
