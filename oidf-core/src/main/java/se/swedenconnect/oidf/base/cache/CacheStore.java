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
package se.swedenconnect.oidf.base.cache;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * A store for fetched federation data. Implement this interface to use another cache, for example a distributed one.
 * <p>
 * A store should remove entries when they expire, for example by using {@link CacheEntryMetadata#expirationTime()}
 * as the time to live of the key. An entry whose value does not expire has no expiration time, and is kept without a
 * time to live; the store may still evict it, for example when it is full. {@link FederationFetchCache} never uses an
 * expired entry, so a store that removes entries late is still safe to use.
 * </p>
 *
 * @author Martin Lindström
 */
public interface CacheStore {

  /**
   * Gets an entry.
   *
   * @param key the key
   * @return the entry, or {@code null} if there is none
   */
  @Nullable CacheEntry get(final @NonNull String key);

  /**
   * Adds or replaces an entry. The entry expires at {@link CacheEntryMetadata#expirationTime()}, or never if it is
   * {@code null}.
   *
   * @param key the key
   * @param entry the entry
   */
  void put(final @NonNull String key, final @NonNull CacheEntry entry);

  /**
   * Records a failed fetch. If the entry has a value that is valid at the time of the error, the value and the rest of
   * the metadata are kept and only the last error is set. Otherwise an entry with only the last error is written. See
   * {@link CacheEntry#withLastError(CacheEntryMetadata.LastError)}.
   * <p>
   * The default implementation reads the entry and writes it back, which is not atomic: an entry written by another
   * thread in between is replaced. A store that can update an entry atomically should override this method.
   * </p>
   *
   * @param key the key
   * @param lastError the failed fetch
   */
  default void putLastError(final @NonNull String key, final CacheEntryMetadata.@NonNull LastError lastError) {
    final CacheEntry entry = this.get(key);
    this.put(key, entry != null
        ? entry.withLastError(lastError)
        : new CacheEntry(null, CacheEntryMetadata.failed(lastError)));
  }

  /**
   * Removes an entry. Does nothing if there is none.
   *
   * @param key the key
   */
  void remove(final @NonNull String key);

}
