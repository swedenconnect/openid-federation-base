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
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.event.CacheStoreFullEvent;
import se.swedenconnect.oidf.base.event.CacheStoreListener;
import se.swedenconnect.oidf.base.event.FederationListeners;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link InMemoryCacheStore}.
 *
 * @author Martin Lindström
 */
class InMemoryCacheStoreTest {

  private static final Instant NOW = Instant.parse("2026-11-19T12:00:00Z");

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final InMemoryCacheStore store = new InMemoryCacheStore(this.clockSettings);

  @Test
  void putGetAndRemove() {
    final CacheEntry entry = this.entry("v", 60);
    assertThat(this.store.get("k")).isNull();
    this.store.put("k", entry);
    assertThat(this.store.get("k")).isSameAs(entry);

    final CacheEntry replacement = this.entry("w", 60);
    this.store.put("k", replacement);
    assertThat(this.store.get("k")).isSameAs(replacement);

    this.store.remove("k");
    assertThat(this.store.get("k")).isNull();
    this.store.remove("k");
  }

  @Test
  void expiredEntryIsRemovedWhenRead() {
    this.store.put("k", this.entry("v", 60));
    this.clock.advance(Duration.ofSeconds(59));
    assertThat(this.store.get("k")).isNotNull();
    this.clock.advance(Duration.ofSeconds(1));
    assertThat(this.store.get("k")).isNull();
    assertThat(this.store.size()).isZero();
  }

  @Test
  void expiredEntriesAreRemovedOnWriteAtMostOnceAMinute() {
    this.store.put("a", this.entry("v", 10));
    this.store.put("b", this.entry("v", 600));

    this.clock.advance(Duration.ofSeconds(30));
    this.store.put("c", this.entry("v", 600));
    assertThat(this.store.size()).isEqualTo(3);

    this.clock.advance(Duration.ofSeconds(30));
    this.store.put("d", this.entry("v", 600));
    assertThat(this.store.size()).isEqualTo(3);
    assertThat(this.store.get("b")).isNotNull();
  }

  @Test
  void fullStoreRemovesExpiredEntriesFirst() {
    final InMemoryCacheStore small = new InMemoryCacheStore(2, this.clockSettings);
    small.put("a", this.entry("v", 600));
    small.put("b", this.entry("v", 10));
    this.clock.advance(Duration.ofSeconds(10));
    small.put("c", this.entry("v", 600));
    assertThat(small.size()).isEqualTo(2);
    assertThat(small.get("a")).isNotNull();
    assertThat(small.get("c")).isNotNull();
  }

  @Test
  void fullStoreRemovesLeastRecentlyUsedEntry() {
    final InMemoryCacheStore small = new InMemoryCacheStore(2, this.clockSettings);
    small.put("a", this.entry("v", 600));
    small.put("b", this.entry("v", 600));
    assertThat(small.get("a")).isNotNull();
    small.put("c", this.entry("v", 600));
    assertThat(small.size()).isEqualTo(2);
    assertThat(small.get("b")).isNull();
    assertThat(small.get("a")).isNotNull();
    assertThat(small.get("c")).isNotNull();

    small.put("c", this.entry("w", 600));
    assertThat(small.size()).isEqualTo(2);
    assertThat(small.get("a")).isNotNull();
  }

  @Test
  void fullStoreTellsTheListenersOnce() {
    final List<CacheStoreFullEvent> events = new ArrayList<>();
    final FederationListeners listeners = new FederationListeners()
        .add(CacheStoreListener.class, new CacheStoreListener() {
          @Override
          public void onStoreFull(final @NonNull CacheStoreFullEvent event) {
            events.add(event);
          }
        });
    final InMemoryCacheStore small = new InMemoryCacheStore(2, listeners, this.clockSettings);
    small.put("a", this.entry("v", 600));
    small.put("b", this.entry("v", 600));
    small.put("c", this.entry("v", 600));
    small.put("d", this.entry("v", 600));
    assertThat(events).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(CacheStoreFullEvent.NAME);
      assertThat(e.getMaxEntries()).isEqualTo(2);
      assertThat(e.getTime()).isEqualTo(NOW);
    });

    small.remove("d");
    small.put("e", this.entry("v", 600));
    small.put("f", this.entry("v", 600));
    assertThat(events).hasSize(2);
  }

  @Test
  void defaultSettings() {
    final InMemoryCacheStore defaults = new InMemoryCacheStore();
    defaults.put("key", new CacheEntry("value", CacheEntryMetadata.fetched(null, Instant.now())));
    assertThat(defaults.get("key")).isNotNull();
  }

  @Test
  void maxEntriesMustBePositive() {
    assertThatThrownBy(() -> new InMemoryCacheStore(0, this.clockSettings))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void putLastErrorKeepsValueAndParsedValue() {
    final CacheEntry entry = this.entry("v", 600);
    final Object parser = new Object();
    entry.setParsedValue(parser, "parsed");
    this.store.put("k", entry);
    final CacheEntryMetadata.LastError lastError =
        new CacheEntryMetadata.LastError(FetchError.timeout("Timed out"), NOW, NOW.plusSeconds(30));
    this.store.putLastError("k", lastError);

    final CacheEntry updated = this.store.get("k");
    assertThat(updated).isNotNull();
    assertThat(updated.value()).isEqualTo("v");
    assertThat(updated.metadata()).isEqualTo(entry.metadata().withLastError(lastError));
    assertThat(updated.getParsedValue(parser)).isEqualTo("parsed");

  }

  @Test
  void putLastErrorWithoutValidValueWritesErrorOnly() {
    final CacheEntryMetadata.LastError lastError =
        new CacheEntryMetadata.LastError(FetchError.timeout("Timed out"), NOW, NOW.plusSeconds(30));
    this.store.putLastError("missing", lastError);
    assertThat(this.store.get("missing")).isEqualTo(new CacheEntry(null, CacheEntryMetadata.failed(lastError)));

    this.store.put("k", this.entry("v", 10));
    this.clock.advance(Duration.ofSeconds(5));
    final CacheEntryMetadata.LastError later = new CacheEntryMetadata.LastError(
        FetchError.timeout("Timed out"), NOW.plusSeconds(10), NOW.plusSeconds(40));
    this.store.putLastError("k", later);
    assertThat(this.store.get("k")).isEqualTo(new CacheEntry(null, CacheEntryMetadata.failed(later)));
  }

  private CacheEntry entry(final String value, final long secondsToLive) {
    final Instant now = this.clock.instant();
    return new CacheEntry(value, CacheEntryMetadata.fetched(now.plusSeconds(secondsToLive), now));
  }

}
