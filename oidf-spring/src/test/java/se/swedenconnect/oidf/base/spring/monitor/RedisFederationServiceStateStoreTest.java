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
package se.swedenconnect.oidf.base.spring.monitor;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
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
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent.Outcome;
import se.swedenconnect.oidf.base.monitor.FederationServiceMonitor;
import se.swedenconnect.oidf.base.monitor.FederationServiceState;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link RedisFederationServiceStateStore}, against Redis in a container.
 *
 * @author Martin Lindström
 */
class RedisFederationServiceStateStoreTest {

  private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

  private static final EntityID RESOLVER = new EntityID("https://resolver.example.com");

  private static final URI RESOLVE = URI.create("https://resolver.example.com/resolve?sub=x");

  private static GenericContainer<?> redis;

  private static LettuceConnectionFactory connectionFactory;

  private static StringRedisTemplate template;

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
  void nodesShareTheState() {
    final FederationServiceMonitor first = new FederationServiceMonitor(
        new RedisFederationServiceStateStore(template, null, null));
    final FederationServiceMonitor second = new FederationServiceMonitor(
        new RedisFederationServiceStateStore(template, null, null));
    first.onServiceCall(this.call(NOW, Outcome.SUCCESS, null));
    second.onServiceCall(this.call(NOW.plusSeconds(10), Outcome.ERROR_RESPONSE,
        FetchError.httpStatus(500, "server_error", "Down")));

    assertThat(first.getStates()).singleElement().satisfies(state -> {
      assertThat(state.getEndpoint()).isEqualTo(FederationEndpoint.RESOLVE);
      assertThat(state.getService()).isEqualTo(RESOLVER.getValue());
      assertThat(state.isFailing()).isTrue();
      assertThat(state.getFailuresSinceSuccess()).isOne();
      assertThat(state.getLastFailureError()).isEqualTo(FetchError.httpStatus(500, "server_error", "Down"));
      assertThat(state.getLatestCall()).isEqualTo(NOW.plusSeconds(10));
    });
    final Long ttl = template.getExpire(RedisFederationServiceStateStore.DEFAULT_KEY_PREFIX + "RESOLVE "
        + RESOLVER.getValue(), TimeUnit.SECONDS);
    assertThat(ttl).isBetween(Duration.ofDays(7).toSeconds() - 5, Duration.ofDays(7).toSeconds());
  }

  @Test
  void concurrentCallsAreAllCounted() throws Exception {
    final RedisFederationServiceStateStore store = new RedisFederationServiceStateStore(template, "x:", null);
    final int threads = 8;
    final CountDownLatch start = new CountDownLatch(1);
    try (final ExecutorService executor = Executors.newFixedThreadPool(threads)) {
      final List<Future<?>> futures = new ArrayList<>();
      for (int i = 0; i < threads; i++) {
        futures.add(executor.submit(() -> {
          start.await();
          store.record(this.call(NOW, Outcome.UNREACHABLE, FetchError.timeout("Timed out")));
          return null;
        }));
      }
      start.countDown();
      for (final Future<?> future : futures) {
        future.get(30, TimeUnit.SECONDS);
      }
    }
    assertThat(store.getStates()).singleElement()
        .extracting(FederationServiceState::getFailuresSinceSuccess).isEqualTo(threads);
  }

  @Test
  void unreadableStateIsLeftOut() {
    final RedisFederationServiceStateStore store = new RedisFederationServiceStateStore(template, null, null);
    assertThat(store.getStates()).isEmpty();
    template.opsForValue().set(RedisFederationServiceStateStore.DEFAULT_KEY_PREFIX + "x", "not json");
    assertThat(store.getStates()).isEmpty();
    store.record(this.call(NOW, Outcome.SUCCESS, null));
    assertThat(store.getStates()).hasSize(1);
    assertThatThrownBy(() -> new RedisFederationServiceStateStore(template, null, Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private FederationServiceCallEvent call(final Instant time, final Outcome outcome, final FetchError error) {
    return new FederationServiceCallEvent(time, FederationEndpoint.RESOLVE, RESOLVE, RESOLVER, outcome, error,
        Duration.ofMillis(7));
  }

}
