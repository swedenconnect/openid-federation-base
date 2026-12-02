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
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.cache.CacheEntry;
import se.swedenconnect.oidf.base.cache.CacheEntryMetadata;
import se.swedenconnect.oidf.base.event.CacheEntryUnreadableEvent;
import se.swedenconnect.oidf.base.event.CacheStoreListener;
import se.swedenconnect.oidf.base.event.FederationListeners;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link RedisCacheStore}, against Redis in a container.
 *
 * @author Martin Lindström
 */
class RedisCacheStoreTest {

  private static GenericContainer<?> redis;

  private static LettuceConnectionFactory connectionFactory;

  private static StringRedisTemplate template;

  private final Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

  private final ClockSettings clockSettings =
      ClockSettings.defaults().withClock(Clock.fixed(this.now, ZoneOffset.UTC));

  private final RedisCacheStore store = new RedisCacheStore(template, null, this.clockSettings);

  @BeforeAll
  static void connect() {
    redis = new GenericContainer<>(DockerImageName.parse("redis:7-alpine"));
    redis.addExposedPort(6379);
    redis.start();
    connectionFactory = new LettuceConnectionFactory(
        new RedisStandaloneConfiguration(redis.getHost(), redis.getMappedPort(6379)));
    connectionFactory.afterPropertiesSet();
    connectionFactory.start();
    template = new StringRedisTemplate(connectionFactory);
  }

  @AfterAll
  static void disconnect() {
    connectionFactory.destroy();
    redis.close();
  }

  @BeforeEach
  void clear() {
    template.execute((RedisCallback<Void>) connection -> {
      connection.serverCommands().flushAll();
      return null;
    });
  }

  @Test
  void putGetAndRemove() {
    final CacheEntry entry = this.entry("v", 60);
    assertThat(this.store.get("k")).isNull();
    this.store.put("k", entry);
    assertThat(this.store.get("k")).isEqualTo(entry);
    assertThat(template.opsForValue().get("oidf:k")).isEqualTo(entry.serialize());

    this.store.remove("k");
    assertThat(this.store.get("k")).isNull();
    this.store.remove("k");
  }

  @Test
  void timeToLiveIsSetFromTheExpiry() {
    this.store.put("k", this.entry("v", 600));
    assertThat(template.getExpire("oidf:k", TimeUnit.SECONDS)).isBetween(598L, 600L);

    this.store.put("k", this.entry("w", 60));
    assertThat(template.getExpire("oidf:k", TimeUnit.SECONDS)).isBetween(58L, 60L);
  }

  @Test
  void entryWithoutExpiryHasNoTimeToLive() {
    this.store.put("k", new CacheEntry("v", CacheEntryMetadata.fetched(null, this.now)));
    assertThat(template.getExpire("oidf:k")).isEqualTo(-1L);
    assertThat(this.store.get("k")).isNotNull();
  }

  @Test
  void expiredEntryIsNotStored() {
    this.store.put("k", this.entry("v", 60));
    this.store.put("k", this.entry("w", -1));
    assertThat(template.hasKey("oidf:k")).isFalse();
  }

  @Test
  void entryExpiredByTheStoreClockIsMissing() {
    final RedisCacheStore later = new RedisCacheStore(template, null,
        ClockSettings.defaults().withClock(Clock.fixed(this.now.plusSeconds(61), ZoneOffset.UTC)));
    this.store.put("k", this.entry("v", 60));
    assertThat(later.get("k")).isNull();
    assertThat(this.store.get("k")).isNotNull();
  }

  @Test
  void keyPrefix() {
    new RedisCacheStore(template, "app:", this.clockSettings).put("k", this.entry("v", 60));
    assertThat(template.hasKey("app:k")).isTrue();

    final RedisCacheStore noPrefix = new RedisCacheStore(template, "", this.clockSettings);
    noPrefix.put("k", this.entry("v", 60));
    assertThat(template.hasKey("k")).isTrue();
    assertThat(noPrefix.get("k")).isNotNull();
  }

  @Test
  void putLastError() {
    this.store.put("k", this.entry("v", 120));
    final CacheEntryMetadata.LastError error = this.lastError();
    this.store.putLastError("k", error);
    final CacheEntry withError = Objects.requireNonNull(this.store.get("k"));
    assertThat(withError.value()).isEqualTo("v");
    assertThat(withError.metadata().lastError()).isEqualTo(error);
    assertThat(template.getExpire("oidf:k", TimeUnit.SECONDS)).isBetween(118L, 120L);

    this.store.putLastError("missing", error);
    final CacheEntry errorOnly = Objects.requireNonNull(this.store.get("missing"));
    assertThat(errorOnly.value()).isNull();
    assertThat(errorOnly.metadata().lastError()).isEqualTo(error);
    assertThat(template.getExpire("oidf:missing", TimeUnit.SECONDS)).isBetween(28L, 30L);
  }

  @Test
  void putLastErrorIsTriedAgainWhenTheEntryChanges() {
    final AtomicInteger changes = new AtomicInteger(1);
    final RedisCacheStore interrupted = new RedisCacheStore(this.interruptingTemplate(changes), null,
        this.clockSettings);
    interrupted.putLastError("k", this.lastError());
    final CacheEntry entry = Objects.requireNonNull(this.store.get("k"));
    assertThat(entry.value()).isEqualTo("other");
    assertThat(entry.metadata().lastError()).isEqualTo(this.lastError());
    assertThat(changes.get()).isZero();
  }

  @Test
  void putLastErrorGivesUpAfterRepeatedChanges() {
    final AtomicInteger changes = new AtomicInteger(RedisCacheStore.MAX_ATTEMPTS);
    final RedisCacheStore interrupted = new RedisCacheStore(this.interruptingTemplate(changes), null,
        this.clockSettings);
    interrupted.putLastError("k", this.lastError());
    final CacheEntry entry = Objects.requireNonNull(this.store.get("k"));
    assertThat(entry.value()).isEqualTo("other");
    assertThat(entry.metadata().lastError()).isNull();
  }

  @Test
  void unreadableEntryIsRemoved() {
    final List<CacheEntryUnreadableEvent> events = new ArrayList<>();
    final RedisCacheStore listened = new RedisCacheStore(template, null, new FederationListeners()
        .add(CacheStoreListener.class, new CacheStoreListener() {
          @Override
          public void onEntryUnreadable(final @NonNull CacheEntryUnreadableEvent event) {
            events.add(event);
          }
        }), this.clockSettings);
    template.opsForValue().set("oidf:k", "not an entry");
    assertThat(listened.get("k")).isNull();
    assertThat(template.hasKey("oidf:k")).isFalse();
    assertThat(events).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(CacheEntryUnreadableEvent.NAME);
      assertThat(e.getKey()).isEqualTo("oidf:k");
      assertThat(e.getReason()).isNotBlank();
    });
  }

  @Test
  void defaults() {
    final RedisCacheStore defaults = new RedisCacheStore(template, null, null);
    defaults.put("k", new CacheEntry("v", CacheEntryMetadata.fetched(null, Instant.now())));
    assertThat(defaults.get("k")).isNotNull();
  }

  /**
   * Gives a template whose transactions are interrupted by another client writing the key, the given number of times.
   */
  private StringRedisTemplate interruptingTemplate(final AtomicInteger changes) {
    final RedisCacheStore other = this.store;
    final StringRedisTemplate interrupting = new StringRedisTemplate(connectionFactory) {
      @Override
      public <T> T execute(final @NonNull RedisCallback<T> action, final boolean exposeConnection) {
        return super.execute(connection -> action.doInRedis(interrupt(connection,
            () -> {
              if (changes.getAndUpdate(n -> Math.max(n - 1, 0)) > 0) {
                other.put("k", new CacheEntry("other", CacheEntryMetadata.fetched(now.plusSeconds(60), now)));
              }
            })), exposeConnection);
      }
    };
    interrupting.afterPropertiesSet();
    return interrupting;
  }

  /**
   * Gives a connection that runs an action before {@code MULTI}.
   */
  private static RedisConnection interrupt(final RedisConnection connection, final Runnable beforeMulti) {
    return (RedisConnection) Proxy.newProxyInstance(RedisCacheStoreTest.class.getClassLoader(),
        new Class<?>[] { RedisConnection.class }, (proxy, method, args) -> {
          if ("multi".equals(method.getName())) {
            beforeMulti.run();
          }
          try {
            return method.invoke(connection, args);
          }
          catch (final InvocationTargetException e) {
            throw e.getCause();
          }
        });
  }

  private CacheEntry entry(final String value, final int lifetimeSeconds) {
    return new CacheEntry(value, CacheEntryMetadata.fetched(this.now.plusSeconds(lifetimeSeconds), this.now));
  }

  private CacheEntryMetadata.LastError lastError() {
    return new CacheEntryMetadata.LastError(FetchError.httpStatus(503, "Unavailable"), this.now,
        this.now.plusSeconds(30));
  }

}
