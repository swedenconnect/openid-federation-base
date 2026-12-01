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
package se.swedenconnect.oidf.base.spring.cache;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.cache.Cache;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.cache.CacheEntry;
import se.swedenconnect.oidf.base.cache.CacheEntryMetadata;
import se.swedenconnect.oidf.base.cache.CacheStore;
import se.swedenconnect.oidf.base.cache.FederationFetchCache;

import java.util.Objects;

/**
 * A {@link CacheStore} on Spring's cache support. The entries are kept in a {@link Cache}, for example one given by
 * the application's {@code CacheManager}.
 * <p>
 * Spring's {@link Cache} has no time to live per entry, so the store keeps the expiration time in the entry's
 * metadata. An expired entry is treated as missing when it is read, and is evicted. Memory is otherwise freed by the
 * settings of the cache, such as its maximum size.
 * </p>
 * <p>
 * The {@link CacheEntry} objects are put in the cache as they are. A cache that keeps objects in memory, such as
 * Caffeine, returns the same object on each read, so a value is parsed at most once by {@link FederationFetchCache}.
 * A cache that serializes its values uses Java serialization of {@link CacheEntry}, unless it is set up otherwise.
 * </p>
 * <p>
 * The store's writes are atomic within one store instance, including
 * {@link #putLastError(String, CacheEntryMetadata.LastError)}, which reads an entry and writes it back. When the cache
 * is shared by several nodes, an entry written by another node in between may be replaced.
 * </p>
 *
 * @author Martin Lindström
 */
public class SpringCacheStore implements CacheStore {

  /** The Spring cache. */
  private final Cache cache;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param cache the Spring cache that holds the entries
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   */
  public SpringCacheStore(final @NonNull Cache cache, final @Nullable ClockSettings clockSettings) {
    this.cache = Objects.requireNonNull(cache, "cache must not be null");
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Gets an entry. An expired entry is evicted and treated as missing.
   *
   * @param key the key
   * @return the entry, or {@code null} if there is none or it has expired
   */
  @Override
  public @Nullable CacheEntry get(final @NonNull String key) {
    Objects.requireNonNull(key, "key must not be null");
    final CacheEntry entry = this.cache.get(key, CacheEntry.class);
    if (entry == null) {
      return null;
    }
    if (entry.metadata().isExpired(this.clockSettings.now())) {
      this.evictExpired(key);
      return null;
    }
    return entry;
  }

  /**
   * Evicts an entry if it has expired. The entry is read again, so that an entry written since it was read is kept.
   *
   * @param key the key
   */
  private synchronized void evictExpired(final @NonNull String key) {
    final CacheEntry entry = this.cache.get(key, CacheEntry.class);
    if (entry != null && entry.metadata().isExpired(this.clockSettings.now())) {
      this.cache.evict(key);
    }
  }

  /** {@inheritDoc} */
  @Override
  public synchronized void put(final @NonNull String key, final @NonNull CacheEntry entry) {
    this.cache.put(Objects.requireNonNull(key, "key must not be null"),
        Objects.requireNonNull(entry, "entry must not be null"));
  }

  /**
   * Records a failed fetch, as described in {@link CacheStore#putLastError(String, CacheEntryMetadata.LastError)}. The
   * update is atomic within this store instance.
   */
  @Override
  public synchronized void putLastError(final @NonNull String key,
      final CacheEntryMetadata.@NonNull LastError lastError) {
    Objects.requireNonNull(lastError, "lastError must not be null");
    final CacheEntry entry = this.get(key);
    this.put(key, entry != null
        ? entry.withLastError(lastError)
        : new CacheEntry(null, CacheEntryMetadata.failed(lastError)));
  }

  /** {@inheritDoc} */
  @Override
  public synchronized void remove(final @NonNull String key) {
    this.cache.evict(Objects.requireNonNull(key, "key must not be null"));
  }

}
