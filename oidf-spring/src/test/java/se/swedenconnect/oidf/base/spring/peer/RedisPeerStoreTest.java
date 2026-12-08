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
package se.swedenconnect.oidf.base.spring.peer;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.trust.peer.PeerData;
import se.swedenconnect.oidf.base.trust.peer.PeerDataCodec;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.oidf.base.trust.peer.PeerRecordSerializer;
import se.swedenconnect.oidf.base.trust.peer.PeerState;
import se.swedenconnect.oidf.base.trust.peer.store.PeerJobLock;
import se.swedenconnect.oidf.base.trust.peer.store.PeerUpdate;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link RedisPeerStore} and {@link RedisPeerJobLock}, against Redis in a container.
 *
 * @author Martin Lindström
 */
class RedisPeerStoreTest {

  private static final EntityID RP = new EntityID("https://rp.example.com");

  private static final EntityID OTHER = new EntityID("https://other.example.com");

  private static final PeerDataCodec CODEC = new PeerDataCodec() {
    @Override
    public @NonNull String encode(final @NonNull PeerData data) {
      return ((TestData) data).value();
    }

    @Override
    public @NonNull PeerData decode(final @NonNull String text) {
      return new TestData(text);
    }
  };
  private static GenericContainer<?> redis;

  private static LettuceConnectionFactory connectionFactory;

  private static StringRedisTemplate template;

  private final Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

  private final ClockSettings clockSettings =
      ClockSettings.defaults().withClock(Clock.fixed(this.now, ZoneOffset.UTC));

  private final RedisPeerStore store =
      new RedisPeerStore(template, null, CODEC, Duration.ofMinutes(10), this.clockSettings);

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
  void updateGetAndRemove() {
    assertThat(this.store.get(RP)).isNull();
    final PeerUpdate first = this.store.update(RP, current -> this.valid(RP, "data"));
    assertThat(first.getPrevious()).isNull();
    assertThat(first.getCurrent()).isNotNull();
    final PeerRecord read = this.store.get(RP);
    assertThat(read).isNotNull();
    assertThat(value(read.getData())).isEqualTo("data");
    assertThat(read.getState()).isEqualTo(PeerState.VALID);
    assertThat(template.getExpire("oidf:peers:record:" + RP.getValue())).isEqualTo(-1L);

    final PeerUpdate changed = this.store.update(RP, current -> this.valid(RP,
        current != null ? value(current.getData()) + "+more" : null));
    assertThat(value(Objects.requireNonNull(changed.getPrevious()).getData())).isEqualTo("data");
    assertThat(value(Objects.requireNonNull(changed.getCurrent()).getData())).isEqualTo("data+more");

    final PeerUpdate removed = this.store.update(RP, current -> null);
    assertThat(removed.getCurrent()).isNull();
    assertThat(removed.getPrevious()).isNotNull();
    assertThat(this.store.get(RP)).isNull();
    this.store.update(RP, current -> this.valid(RP, null));
    this.store.remove(RP);
    assertThat(this.store.get(RP)).isNull();
    assertThatThrownBy(() -> this.store.update(RP, current -> this.valid(OTHER, null)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void timeToLive() {
    this.store.update(RP, current -> this.notFound(RP, this.now.plusSeconds(300)));
    assertThat(template.getExpire("oidf:peers:record:" + RP.getValue(), TimeUnit.SECONDS)).isBetween(898L, 900L);
    assertThat(this.store.get(RP)).isNotNull();

    assertThat(this.store.update(OTHER, current -> this.notFound(OTHER, this.now)).getCurrent()).isNull();
    assertThat(template.hasKey("oidf:peers:record:" + OTHER.getValue())).isFalse();

    final RedisPeerStore later = new RedisPeerStore(template, null, CODEC, null,
        ClockSettings.defaults().withClock(Clock.fixed(this.now.plusSeconds(300), ZoneOffset.UTC)));
    assertThat(later.get(RP)).isNull();
    final PeerUpdate removed = later.update(RP, current -> current);
    assertThat(removed.getCurrent()).isNull();
    assertThat(removed.getPrevious()).isNotNull();
  }

  @Test
  void entityIdsAndUnreadableRecords() {
    this.store.update(RP, current -> this.valid(RP, null));
    this.store.update(OTHER, current -> this.valid(OTHER, null));
    final PeerJobLock.Lease lease = this.store.getJobLock().tryAcquire("job", Duration.ofMinutes(1));
    assertThat(lease).isNotNull();
    assertThat(this.store.getEntityIds()).containsExactlyInAnyOrder(RP, OTHER);
    lease.close();

    template.opsForValue().set("oidf:peers:record:" + RP.getValue(), "not json");
    assertThat(this.store.get(RP)).isNull();
    assertThat(template.hasKey("oidf:peers:record:" + RP.getValue())).isFalse();

    final RedisPeerStore prefixed = new RedisPeerStore(template, "x[1]:", CODEC, null, null);
    prefixed.update(RP, current -> this.valid(RP, null));
    assertThat(prefixed.getEntityIds()).containsExactly(RP);
    assertThatThrownBy(() -> new RedisPeerStore(template, null, CODEC, Duration.ofSeconds(-1), null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void concurrentUpdates() throws Exception {
    this.store.update(RP, current -> this.valid(RP, "0"));
    final int threads = 4;
    final int updates = 10;
    final CountDownLatch start = new CountDownLatch(1);
    final AtomicInteger calls = new AtomicInteger();
    try (final ExecutorService executor = Executors.newFixedThreadPool(threads)) {
      final List<Future<?>> futures = new ArrayList<>();
      for (int i = 0; i < threads; i++) {
        futures.add(executor.submit(() -> {
          start.await();
          for (int j = 0; j < updates; j++) {
            this.store.update(RP, current -> {
              calls.incrementAndGet();
              return this.valid(RP,
                  String.valueOf(
                      Integer.parseInt(Objects.requireNonNull(value(Objects.requireNonNull(current).getData())))
                      + 1));
            });
          }
          return null;
        }));
      }
      start.countDown();
      for (final Future<?> future : futures) {
        future.get(30, TimeUnit.SECONDS);
      }
    }
    assertThat(value(Objects.requireNonNull(this.store.get(RP)).getData()))
        .isEqualTo(String.valueOf(threads * updates));
    assertThat(calls.get()).isGreaterThanOrEqualTo(threads * updates);
  }

  @Test
  void aChangeIsSeenByOneNode() throws Exception {
    final List<RedisPeerStore> nodes = List.of(this.store,
        new RedisPeerStore(template, null, CODEC, Duration.ofMinutes(10), this.clockSettings));
    final AtomicInteger added = new AtomicInteger();
    this.onAllNodes(nodes, node -> {
      final PeerUpdate update = node.update(RP, current -> current != null ? current : this.valid(RP, "x"));
      if (update.getPrevious() == null && update.getCurrent() != null) {
        added.incrementAndGet();
      }
    });
    final AtomicInteger removed = new AtomicInteger();
    this.onAllNodes(nodes, node -> {
      if (node.update(RP, current -> null).getPrevious() != null) {
        removed.incrementAndGet();
      }
    });
    assertThat(added.get()).isOne();
    assertThat(removed.get()).isOne();
  }

  /**
   * Runs a change on 8 threads at once, spread over the nodes.
   */
  private void onAllNodes(final List<RedisPeerStore> nodes, final Consumer<RedisPeerStore> change)
      throws Exception {
    final int threads = 8;
    final CountDownLatch start = new CountDownLatch(1);
    try (final ExecutorService executor = Executors.newFixedThreadPool(threads)) {
      final List<Future<?>> futures = new ArrayList<>();
      for (int i = 0; i < threads; i++) {
        final RedisPeerStore node = nodes.get(i % nodes.size());
        futures.add(executor.submit(() -> {
          start.await();
          change.accept(node);
          return null;
        }));
      }
      start.countDown();
      for (final Future<?> future : futures) {
        future.get(30, TimeUnit.SECONDS);
      }
    }
  }

  @Test
  void jobLock() {
    final PeerJobLock lock = this.store.getJobLock();
    final PeerJobLock other = new RedisPeerStore(template, null, null, null, null).getJobLock();
    final PeerJobLock.Lease lease = lock.tryAcquire("renewal", Duration.ofSeconds(30));
    assertThat(lease).isNotNull();
    assertThat(other.tryAcquire("renewal", Duration.ofSeconds(30))).isNull();
    assertThat(lease.extend()).isTrue();
    assertThat(template.getExpire("oidf:peers:lock:renewal", TimeUnit.SECONDS)).isBetween(28L, 30L);

    template.delete("oidf:peers:lock:renewal");
    final PeerJobLock.Lease taken = other.tryAcquire("renewal", Duration.ofSeconds(30));
    assertThat(taken).isNotNull();
    assertThat(lease.extend()).isFalse();
    lease.close();
    assertThat(lock.tryAcquire("renewal", Duration.ofSeconds(30))).isNull();
    taken.close();
    assertThat(lock.tryAcquire("renewal", Duration.ofSeconds(30))).isNotNull();
  }

  private PeerRecord valid(final EntityID entityId, final @Nullable String data) {
    return PeerRecord.valid(entityId, "federation",
        ResolvedMetadata.of(Map.of("openid_relying_party", Map.of("client_name", "RP"))), Set.of(),
        data != null ? new TestData(data) : null);
  }

  private static @Nullable String value(final @Nullable PeerData data) {
    return data != null ? ((TestData) data).value() : null;
  }

  /**
   * The application's data in the tests.
   *
   * @param value the value
   */
  private record TestData(String value) implements PeerData {
  }

  private PeerRecord notFound(final EntityID entityId, final Instant removalTime) {
    final Map<String, Object> json = new LinkedHashMap<>();
    json.put("entity_id", entityId.getValue());
    json.put("state", "NOT_FOUND");
    json.put("source", "federation");
    json.put("resolved_at", this.now.getEpochSecond());
    json.put("removal_time", removalTime.getEpochSecond());
    try {
      return new PeerRecordSerializer(CODEC).fromJson(json);
    }
    catch (final ParseException e) {
      throw new IllegalStateException(e);
    }
  }

}
