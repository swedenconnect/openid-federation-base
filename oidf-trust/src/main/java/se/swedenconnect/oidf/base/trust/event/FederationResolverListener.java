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
 * Listener for the events of using a federation resolver.
 *
 * @author Martin Lindström
 */
public interface FederationResolverListener extends FederationListener {

  /**
   * Called when the keys held for a resolver change, also at the first load.
   *
   * @param event the event
   */
  default void onResolverKeysChanged(final @NonNull ResolverKeysChangedEvent event) {
  }

  /**
   * Called when a resolve response is rejected.
   *
   * @param event the event
   */
  default void onResolveResponseRejected(final @NonNull ResolveResponseRejectedEvent event) {
  }

  /**
   * Called when a call to the resolver fails.
   *
   * @param event the event
   */
  default void onResolverCallFailed(final @NonNull ResolverCallFailedEvent event) {
  }

}
