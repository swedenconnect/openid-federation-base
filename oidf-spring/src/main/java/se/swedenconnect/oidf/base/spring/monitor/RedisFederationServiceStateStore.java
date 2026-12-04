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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.DefaultStringRedisConnection;
import org.springframework.data.redis.connection.SetCondition;
import org.springframework.data.redis.connection.StringRedisConnection;
import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.types.Expiration;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.monitor.FederationServiceState;
import se.swedenconnect.oidf.base.monitor.FederationServiceStateStore;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ThreadLocalRandom;

/**
 * A {@link FederationServiceStateStore} on Spring Data Redis, where the nodes of a deployment share the state of the
 * federation services, so that every node reports the same. Spring Data Redis is an optional dependency of
 * {@code oidf-spring} and must be added by the application that uses this class.
 * <p>
 * The state of a service is stored as the JSON of {@link FederationServiceState#toJson()} under the key
 * {@code <prefix><endpoint> <service>}, where the prefix is by default {@value #DEFAULT_KEY_PREFIX}. A call is recorded
 * in a Redis transaction that is dropped if another node changes the key in between, and is then tried again, at most
 * {@value #MAX_ATTEMPTS} times. Each key lives for a time after the latest call to the service, by default
 * {@link #DEFAULT_TIME_TO_LIVE}, so that services that are no longer called are forgotten.
 * </p>
 *
 * @author Martin Lindström
 */
public class RedisFederationServiceStateStore implements FederationServiceStateStore {

  /** The default prefix of the keys. */
  public static final String DEFAULT_KEY_PREFIX = "oidf:services:";

  /** The default time a state is kept after the latest call to the service: 7 days. */
  public static final Duration DEFAULT_TIME_TO_LIVE = Duration.ofDays(7);

  /** The number of attempts to record a call when other nodes change the state. */
  static final int MAX_ATTEMPTS = 20;

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(RedisFederationServiceStateStore.class);

  /** The Redis template. */
  private final StringRedisTemplate template;

  /** The prefix of the keys. */
  private final String keyPrefix;

  /** The time a state is kept after the latest call. */
  private final Duration timeToLive;

  /**
   * Constructor.
   *
   * @param template the Redis template
   * @param keyPrefix the prefix of the keys, or {@code null} for {@value #DEFAULT_KEY_PREFIX}
   * @param timeToLive the time a state is kept after the latest call to the service, or {@code null} for
   *     {@link #DEFAULT_TIME_TO_LIVE}
   * @throws IllegalArgumentException if the time to live is not positive
   */
  public RedisFederationServiceStateStore(final @NonNull StringRedisTemplate template,
      final @Nullable String keyPrefix, final @Nullable Duration timeToLive) {
    this.template = Objects.requireNonNull(template, "template must not be null");
    this.keyPrefix = keyPrefix != null ? keyPrefix : DEFAULT_KEY_PREFIX;
    this.timeToLive = timeToLive != null ? timeToLive : DEFAULT_TIME_TO_LIVE;
    if (!this.timeToLive.isPositive()) {
      throw new IllegalArgumentException("timeToLive must be positive");
    }
  }

  /**
   * Records a call in a Redis transaction, and tries again if another node changes the state in between.
   *
   * @throws IllegalStateException if other nodes changed the state at every attempt
   */
  @Override
  public void record(final @NonNull FederationServiceCallEvent event) {
    Objects.requireNonNull(event, "event must not be null");
    final String key = this.keyPrefix + FederationServiceState.keyOf(event);
    for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      final Boolean done = this.template.execute(
          connection -> this.record(new DefaultStringRedisConnection(connection), key, event), true);
      if (Boolean.TRUE.equals(done)) {
        log.trace("Recorded the {} call to {} in {}", event.getOutcome(), event.getUri(), key);
        return;
      }
      pause(attempt);
    }
    throw new IllegalStateException("The call to %s was not recorded, since other nodes changed its state %d times"
        .formatted(key, MAX_ATTEMPTS));
  }

  /**
   * Gets the states of all services, by scanning the keys with the prefix. A state that cannot be read is logged and
   * left out.
   */
  @Override
  public @NonNull List<FederationServiceState> getStates() {
    final List<String> keys = new ArrayList<>();
    final ScanOptions options = ScanOptions.scanOptions().match(escape(this.keyPrefix) + "*").count(1000).build();
    try (final Cursor<String> cursor = this.template.scan(options)) {
      cursor.forEachRemaining(keys::add);
    }
    if (keys.isEmpty()) {
      return List.of();
    }
    final List<String> values = this.template.opsForValue().multiGet(keys);
    if (values == null) {
      return List.of();
    }
    final List<FederationServiceState> states = new ArrayList<>();
    for (int i = 0; i < values.size(); i++) {
      final FederationServiceState state = parse(keys.get(i), values.get(i));
      if (state != null) {
        states.add(state);
      }
    }
    return states;
  }

  /**
   * Records a call in a transaction.
   *
   * @param connection the connection
   * @param key the key
   * @param event the call
   * @return whether the transaction was carried out
   */
  private boolean record(final @NonNull StringRedisConnection connection, final @NonNull String key,
      final @NonNull FederationServiceCallEvent event) {
    connection.watch(key.getBytes(StandardCharsets.UTF_8));
    final FederationServiceState previous = parse(key, connection.get(key));
    final FederationServiceState state = FederationServiceState.after(previous, event);
    connection.multi();
    connection.set(key, state.toJson(), SetCondition.upsert(), Expiration.from(this.timeToLive));
    final List<Object> result = connection.exec();
    return result != null && !result.isEmpty();
  }

  /**
   * Reads a stored state.
   *
   * @param key the key, for the log
   * @param value the stored value, or {@code null}
   * @return the state, or {@code null} if there is none or it cannot be read
   */
  private static @Nullable FederationServiceState parse(final @NonNull String key, final @Nullable String value) {
    if (value == null) {
      return null;
    }
    try {
      return FederationServiceState.parse(value);
    }
    catch (final ParseException | RuntimeException e) {
      log.warn("The federation service state {} cannot be read: {}", key, e.getMessage());
      return null;
    }
  }

  /**
   * Escapes the characters that have a meaning in a Redis key pattern.
   *
   * @param value the value
   * @return the escaped value
   */
  private static @NonNull String escape(final @NonNull String value) {
    return value.replaceAll("([*?\\[\\]\\\\])", "\\\\$1");
  }

  /**
   * Pauses before another attempt, for a random time that grows with the number of attempts.
   *
   * @param attempt the number of the attempt that failed
   * @throws IllegalStateException if the thread is interrupted
   */
  private static void pause(final int attempt) {
    try {
      Thread.sleep(ThreadLocalRandom.current().nextLong(1, 5L * attempt + 2));
    }
    catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("Interrupted while recording a federation service call", e);
    }
  }

}
