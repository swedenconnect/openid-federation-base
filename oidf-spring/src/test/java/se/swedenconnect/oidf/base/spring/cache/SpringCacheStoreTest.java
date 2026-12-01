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

import org.junit.jupiter.api.Test;
import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.cache.concurrent.ConcurrentMapCacheManager;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.cache.CacheEntry;
import se.swedenconnect.oidf.base.cache.CacheEntryMetadata;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link SpringCacheStore}.
 *
 * @author Martin Lindström
 */
class SpringCacheStoreTest {

  private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

  private final MovableClock clock = new MovableClock();

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final Cache cache = new ConcurrentMapCache("federation");

  private final SpringCacheStore store = new SpringCacheStore(this.cache, this.clockSettings);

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
  void expiredEntryIsMissingAndEvicted() {
    this.store.put("k", this.entry("v", 60));
    this.clock.advance(Duration.ofSeconds(59));
    assertThat(this.store.get("k")).isNotNull();
    this.clock.advance(Duration.ofSeconds(1));
    assertThat(this.store.get("k")).isNull();
    assertThat(this.cache.get("k")).isNull();
  }

  @Test
  void entryWithoutExpirationIsKept() {
    this.store.put("k", new CacheEntry("v", CacheEntryMetadata.fetched(null, NOW)));
    this.clock.advance(Duration.ofDays(365));
    assertThat(this.store.get("k")).isNotNull();
  }

  @Test
  void putLastError() {
    final CacheEntry entry = this.entry("v", 120);
    this.store.put("k", entry);
    final CacheEntryMetadata.LastError error = this.lastError();
    this.store.putLastError("k", error);
    final CacheEntry withError = Objects.requireNonNull(this.store.get("k"));
    assertThat(withError.value()).isEqualTo("v");
    assertThat(withError.metadata().lastError()).isEqualTo(error);

    this.store.putLastError("missing", error);
    final CacheEntry errorOnly = Objects.requireNonNull(this.store.get("missing"));
    assertThat(errorOnly.value()).isNull();
    assertThat(errorOnly.metadata().lastError()).isEqualTo(error);

    this.clock.advance(Duration.ofSeconds(30));
    assertThat(this.store.get("missing")).isNull();
  }

  @Test
  void cacheThatSerializesItsValues() {
    final ConcurrentMapCacheManager manager = new ConcurrentMapCacheManager("federation");
    manager.setStoreByValue(true);
    manager.setBeanClassLoader(this.getClass().getClassLoader());
    final SpringCacheStore serializing =
        new SpringCacheStore(Objects.requireNonNull(manager.getCache("federation")), this.clockSettings);

    final CacheEntry entry = new CacheEntry("v", CacheEntryMetadata.fetched(NOW.plusSeconds(60), NOW));
    serializing.put("k", entry);
    final CacheEntry read = serializing.get("k");
    assertThat(read).isEqualTo(entry).isNotSameAs(entry);

    serializing.putLastError("k", this.lastError());
    assertThat(Objects.requireNonNull(serializing.get("k")).metadata().lastError()).isEqualTo(this.lastError());

    this.clock.advance(Duration.ofSeconds(60));
    assertThat(serializing.get("k")).isNull();
  }

  @Test
  void defaults() {
    final SpringCacheStore defaults = new SpringCacheStore(new ConcurrentMapCache("federation"), null);
    defaults.put("k", new CacheEntry("v", CacheEntryMetadata.fetched(null, Instant.now())));
    assertThat(defaults.get("k")).isNotNull();
  }

  private CacheEntry entry(final String value, final int lifetimeSeconds) {
    return new CacheEntry(value, CacheEntryMetadata.fetched(this.clock.instant().plusSeconds(lifetimeSeconds),
        this.clock.instant()));
  }

  private CacheEntryMetadata.LastError lastError() {
    return new CacheEntryMetadata.LastError(FetchError.httpStatus(503, "Unavailable"), NOW, NOW.plusSeconds(30));
  }

  /**
   * A clock that stands still until it is moved forward.
   */
  private static final class MovableClock extends Clock {

    private Instant now = NOW;

    void advance(final Duration duration) {
      this.now = this.now.plus(duration);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(final ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return this.now;
    }
  }

}
