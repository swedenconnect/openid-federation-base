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
 * Listener for the events of the cache stores.
 *
 * @author Martin Lindström
 */
public interface CacheStoreListener extends FederationListener {

  /**
   * Called when a store finds an entry it cannot read, and removes it.
   *
   * @param event the event
   */
  default void onEntryUnreadable(final @NonNull CacheEntryUnreadableEvent event) {
  }

  /**
   * Called when a store becomes full and starts dropping entries that have not expired.
   *
   * @param event the event
   */
  default void onStoreFull(final @NonNull CacheStoreFullEvent event) {
  }

}
