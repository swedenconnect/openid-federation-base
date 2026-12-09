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
 * Listener for the events of an {@link se.swedenconnect.oidf.base.publish.EntityConfigurationProvider
 * EntityConfigurationProvider}, which keeps an entity's own signed Entity Configuration.
 *
 * @author Martin Lindström
 */
public interface EntityConfigurationListener extends FederationListener {

  /**
   * Called when the Entity Configuration has been signed.
   *
   * @param event the event
   */
  default void onEntityConfigurationIssued(final @NonNull EntityConfigurationIssuedEvent event) {
  }

  /**
   * Called when the Entity Configuration could not be signed.
   *
   * @param event the event
   */
  default void onEntityConfigurationSigningFailed(final @NonNull EntityConfigurationSigningFailedEvent event) {
  }

  /**
   * Called when a trust mark for the Entity Configuration could not be fetched, or failed the checks.
   *
   * @param event the event
   */
  default void onEntityConfigurationTrustMarkFailed(final @NonNull EntityConfigurationTrustMarkFailedEvent event) {
  }

}
