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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.event.CacheStoreFullEvent;
import se.swedenconnect.oidf.base.event.CacheStoreListener;
import se.swedenconnect.oidf.base.event.FederationListeners;

import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Objects;

/**
 * A {@link CacheStore} that keeps the entries in memory.
 * <p>
 * An expired entry is removed when it is read. When an entry is written, all expired entries are removed, at most
 * once a minute. When the store is full, expired entries are removed first, and then the entry that was used least
 * recently. No background thread is used.
 * </p>
 * <p>
 * The store returns the same entry object on each read, so a value is parsed at most once by
 * {@link FederationFetchCache}.
 * </p>
 *
 * @author Martin Lindström
 */
public class InMemoryCacheStore implements CacheStore {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(InMemoryCacheStore.class);

  /** The default maximum number of entries. */
  public static final int DEFAULT_MAX_ENTRIES = 10_000;

  /** How often expired entries are removed when entries are written. */
  private static final Duration SWEEP_INTERVAL = Duration.ofMinutes(1);

  /** The entries, in order of use, the least recently used first. Guarded by {@code this}. */
  private final LinkedHashMap<String, CacheEntry> entries = new LinkedHashMap<>(16, 0.75f, true);

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** The maximum number of entries. */
  private final int maxEntries;

  /** The earliest time of the next removal of all expired entries. Guarded by {@code this}. */
  private Instant nextSweep;

  /** The listeners. */
  private final FederationListeners listeners;

  /** Whether the store has dropped an entry that had not expired, and has not had room since. */
  private boolean full;

  /**
   * Creates a store that uses {@link ClockSettings#defaults()} and holds at most {@value #DEFAULT_MAX_ENTRIES}
   * entries.
   */
  public InMemoryCacheStore() {
    this(null);
  }

  /**
   * Creates a store that uses the given clock and holds at most {@value #DEFAULT_MAX_ENTRIES} entries.
   *
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   */
  public InMemoryCacheStore(final @Nullable ClockSettings clockSettings) {
    this(DEFAULT_MAX_ENTRIES, clockSettings);
  }

  /**
   * Creates a store that uses the given clock and holds at most the given number of entries.
   *
   * @param maxEntries the maximum number of entries
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if {@code maxEntries} is less than 1
   */
  public InMemoryCacheStore(final int maxEntries, final @Nullable ClockSettings clockSettings) {
    this(maxEntries, null, clockSettings);
  }

  /**
   * Creates a store that uses the given clock, holds at most the given number of entries, and tells the
   * {@link CacheStoreListener}s when it becomes full.
   *
   * @param maxEntries the maximum number of entries
   * @param listeners the listeners, or {@code null} for none
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if {@code maxEntries} is less than 1
   */
  public InMemoryCacheStore(final int maxEntries, final @Nullable FederationListeners listeners,
      final @Nullable ClockSettings clockSettings) {
    this.listeners = listeners != null ? listeners : new FederationListeners();
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    if (maxEntries < 1) {
      throw new IllegalArgumentException("maxEntries must be at least 1");
    }
    this.maxEntries = maxEntries;
    this.nextSweep = this.clockSettings.now().plus(SWEEP_INTERVAL);
  }

  /** {@inheritDoc} */
  @Override
  public synchronized @Nullable CacheEntry get(final @NonNull String key) {
    final CacheEntry entry = this.entries.get(key);
    if (entry == null) {
      return null;
    }
    if (entry.metadata().isExpired(this.clockSettings.now())) {
      this.entries.remove(key);
      return null;
    }
    return entry;
  }

  /** {@inheritDoc} */
  @Override
  public synchronized void put(final @NonNull String key, final @NonNull CacheEntry entry) {
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(entry, "entry must not be null");
    final Instant now = this.clockSettings.now();
    final boolean full = this.entries.size() >= this.maxEntries && !this.entries.containsKey(key);
    if (full || !now.isBefore(this.nextSweep)) {
      this.nextSweep = now.plus(SWEEP_INTERVAL);
      this.entries.values().removeIf(e -> e.metadata().isExpired(now));
    }
    if (this.entries.size() >= this.maxEntries && !this.entries.containsKey(key)) {
      final Iterator<CacheEntry> leastRecentlyUsed = this.entries.values().iterator();
      leastRecentlyUsed.next();
      leastRecentlyUsed.remove();
      if (!this.full) {
        this.full = true;
        log.warn("The in-memory cache store is full with {} entries, and drops the least recently used",
            this.maxEntries);
        this.listeners.publish(CacheStoreListener.class, () -> new CacheStoreFullEvent(now, this.maxEntries),
            CacheStoreListener::onStoreFull);
      }
    }
    else if (!this.entries.containsKey(key)) {
      this.full = false;
    }
    this.entries.put(key, entry);
  }

  /**
   * Records a failed fetch, as described in {@link CacheStore#putLastError(String, CacheEntryMetadata.LastError)}. The
   * update is atomic.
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
    this.entries.remove(key);
  }

  /**
   * Gives the number of entries, including expired entries that have not been removed yet.
   *
   * @return the number of entries
   */
  public synchronized int size() {
    return this.entries.size();
  }

}
