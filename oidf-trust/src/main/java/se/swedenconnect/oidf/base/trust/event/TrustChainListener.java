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
 * Listener for the events of building and validating trust chains.
 *
 * @author Martin Lindström
 */
public interface TrustChainListener extends FederationListener {

  /**
   * Called when a trust chain is not valid.
   *
   * @param event the event
   */
  default void onTrustChainRejected(final @NonNull TrustChainRejectedEvent event) {
  }

  /**
   * Called when a build stops because the request limit is reached.
   *
   * @param event the event
   */
  default void onRequestLimitReached(final @NonNull TrustChainRequestLimitEvent event) {
  }

  /**
   * Called when no valid trust chain is found for an entity.
   *
   * @param event the event
   */
  default void onNoTrustChain(final @NonNull NoTrustChainEvent event) {
  }

}
