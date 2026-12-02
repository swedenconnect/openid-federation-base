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

import java.time.Instant;

/**
 * Published by the in-memory cache store when it becomes full and drops an entry that has not expired to make room for
 * a new one. It is published again only after the store has had room in between.
 *
 * @author Martin Lindström
 */
public class CacheStoreFullEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_cache_store_full";

  /** The maximum number of entries of the store. */
  private final int maxEntries;

  /**
   * Constructor.
   *
   * @param time when the store became full
   * @param maxEntries the maximum number of entries of the store
   */
  public CacheStoreFullEvent(final @NonNull Instant time, final int maxEntries) {
    super(time);
    this.maxEntries = maxEntries;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the maximum number of entries of the store.
   *
   * @return the maximum number of entries
   */
  public int getMaxEntries() {
    return this.maxEntries;
  }

}
