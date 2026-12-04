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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.connection.DefaultStringRedisConnection;
import org.springframework.data.redis.connection.SetCondition;
import org.springframework.data.redis.connection.StringRedisConnection;
import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.types.Expiration;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.trust.peer.PeerDataCodec;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.oidf.base.trust.peer.PeerRecordSerializer;
import se.swedenconnect.oidf.base.trust.peer.store.PeerJobLock;
import se.swedenconnect.oidf.base.trust.peer.store.PeerStore;
import se.swedenconnect.oidf.base.trust.peer.store.PeerUpdate;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.UnaryOperator;

/**
 * A {@link PeerStore} on Spring Data Redis, for a peer registry shared by several instances of an application. Spring
 * Data Redis is an optional dependency of {@code oidf-spring} and must be added by the application that uses this
 * class.
 * <p>
 * A record is stored as the JSON written by {@link PeerRecordSerializer}, under the key
 * {@code <prefix>record:<entity identifier>}, where the prefix is by default {@value #DEFAULT_KEY_PREFIX}. The time
 * to live of the key is the time until the record's removal time, plus a margin, so that the renewal of the registry
 * normally removes the record first. A record without a removal time is stored without a time to live.
 * </p>
 * <p>
 * {@link #update(EntityID, UnaryOperator)} reads the record and writes it back in a Redis transaction that is dropped
 * if another node changes the key in between ({@code WATCH}, {@code MULTI} and {@code EXEC}). The update is then
 * tried again after a short random pause, at most {@value #MAX_ATTEMPTS} times in all. The job lock is a
 * {@link RedisPeerJobLock} under the key {@code <prefix>lock:<job>}.
 * </p>
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public class RedisPeerStore<D> implements PeerStore<D> {

  /** The default prefix of the keys. */
  public static final String DEFAULT_KEY_PREFIX = "oidf:peers:";

  /** The default margin added to the time to live of a key: 1 hour. */
  public static final Duration DEFAULT_TIME_TO_LIVE_MARGIN = Duration.ofHours(1);

  /** The number of attempts to update a record when other nodes change it. */
  static final int MAX_ATTEMPTS = 20;

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(RedisPeerStore.class);

  /** The Redis template. */
  private final StringRedisTemplate template;

  /** The prefix of the keys of the records. */
  private final String recordPrefix;

  /** The serializer. */
  private final PeerRecordSerializer<D> serializer;

  /** The margin added to the time to live of a key. */
  private final Duration timeToLiveMargin;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** The job lock. */
  private final PeerJobLock jobLock;

  /**
   * Constructor.
   *
   * @param template the Redis template
   * @param keyPrefix the prefix of the keys, or {@code null} for {@value #DEFAULT_KEY_PREFIX}
   * @param codec the codec for the application's data, or {@code null} if the records have no data
   * @param timeToLiveMargin the margin added to the time to live of a key, or {@code null} for
   *     {@link #DEFAULT_TIME_TO_LIVE_MARGIN}
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if the margin is negative
   */
  public RedisPeerStore(final @NonNull StringRedisTemplate template, final @Nullable String keyPrefix,
      final @Nullable PeerDataCodec<D> codec, final @Nullable Duration timeToLiveMargin,
      final @Nullable ClockSettings clockSettings) {
    this.template = Objects.requireNonNull(template, "template must not be null");
    final String prefix = keyPrefix != null ? keyPrefix : DEFAULT_KEY_PREFIX;
    this.recordPrefix = prefix + "record:";
    this.serializer = new PeerRecordSerializer<>(codec);
    this.timeToLiveMargin = timeToLiveMargin != null ? timeToLiveMargin : DEFAULT_TIME_TO_LIVE_MARGIN;
    if (this.timeToLiveMargin.isNegative()) {
      throw new IllegalArgumentException("timeToLiveMargin must not be negative");
    }
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    this.jobLock = new RedisPeerJobLock(template, prefix + "lock:");
  }

  /**
   * Gets a record. A record that cannot be read is logged, deleted and treated as missing.
   */
  @Override
  public @Nullable PeerRecord<D> get(final @NonNull EntityID entityId) {
    final String key = this.key(entityId);
    final String value = this.template.opsForValue().get(key);
    final PeerRecord<D> peer = this.parse(key, value);
    if (peer == null && value != null) {
      this.template.delete(key);
    }
    final boolean usable = peer != null && !peer.isRemovable(this.clockSettings.now());
    log.trace("Read the peer record {}: {}", key, peer == null ? "none" : usable ? peer.getState() : "removable");
    return usable ? peer : null;
  }

  /**
   * Changes a record in a Redis transaction, and tries again if another node changes the record in between.
   *
   * @throws IllegalStateException if other nodes changed the record at every attempt
   */
  @Override
  public @NonNull PeerUpdate<D> update(final @NonNull EntityID entityId,
      final @NonNull UnaryOperator<@Nullable PeerRecord<D>> change) {
    Objects.requireNonNull(change, "change must not be null");
    final String key = this.key(entityId);
    for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      final Outcome<D> outcome = this.template.execute(
          connection -> this.update(new DefaultStringRedisConnection(connection), key, entityId, change), true);
      if (outcome.done()) {
        final PeerRecord<D> updated = outcome.peer();
        log.trace("Updated the peer record {}: {}", key, updated != null ? updated.getState() : "removed");
        return new PeerUpdate<>(outcome.previous(), outcome.peer());
      }
      pause(attempt);
    }
    throw new IllegalStateException("The record of %s was not updated, since other nodes changed it %d times"
        .formatted(entityId, MAX_ATTEMPTS));
  }

  /** {@inheritDoc} */
  @Override
  public void remove(final @NonNull EntityID entityId) {
    this.template.delete(this.key(entityId));
    log.trace("Deleted the peer record {}", this.key(entityId));
  }

  /**
   * Gets the entity identifiers of the stored records, by scanning the keys with the prefix of the records.
   */
  @Override
  public @NonNull Collection<EntityID> getEntityIds() {
    final List<EntityID> entityIds = new ArrayList<>();
    final ScanOptions options = ScanOptions.scanOptions().match(escape(this.recordPrefix) + "*").count(1000).build();
    try (final Cursor<String> cursor = this.template.scan(options)) {
      cursor.forEachRemaining(key -> entityIds.add(new EntityID(key.substring(this.recordPrefix.length()))));
    }
    return entityIds;
  }

  /**
   * Gives a {@link RedisPeerJobLock}, shared by the nodes that use the same Redis and key prefix.
   */
  @Override
  public @NonNull PeerJobLock getJobLock() {
    return this.jobLock;
  }

  /**
   * Changes a record in a transaction.
   *
   * @param connection the connection
   * @param key the Redis key
   * @param entityId the entity identifier
   * @param change the change
   * @return whether the transaction was carried out, the record that was replaced and the new record
   */
  private @NonNull Outcome<D> update(final @NonNull StringRedisConnection connection, final @NonNull String key,
      final @NonNull EntityID entityId, final @NonNull UnaryOperator<@Nullable PeerRecord<D>> change) {
    connection.watch(key.getBytes(StandardCharsets.UTF_8));
    final Instant now = this.clockSettings.now();
    final PeerRecord<D> current = this.parse(key, connection.get(key));
    final PeerRecord<D> next = change.apply(current != null && !current.isRemovable(now) ? current : null);
    if (next != null && !entityId.equals(next.getEntityId())) {
      connection.unwatch();
      throw new IllegalArgumentException("A record for %s was given for %s".formatted(next.getEntityId(), entityId));
    }
    final boolean keep = next != null && !next.isRemovable(now);
    connection.multi();
    if (!keep) {
      connection.del(key);
    }
    else if (next.getRemovalTime() == null) {
      connection.set(key, this.serializer.serialize(next));
    }
    else {
      final Duration timeToLive = Duration.between(now, next.getRemovalTime()).plus(this.timeToLiveMargin);
      connection.set(key, this.serializer.serialize(next), SetCondition.upsert(), Expiration.from(timeToLive));
    }
    final List<Object> result = connection.exec();
    return new Outcome<>(result != null && !result.isEmpty(), current, keep ? next : null);
  }

  /**
   * Reads a stored record. A record that cannot be read is logged.
   *
   * @param key the Redis key
   * @param value the stored value, or {@code null}
   * @return the record, or {@code null} if there is none or it cannot be read
   */
  private @Nullable PeerRecord<D> parse(final @NonNull String key, final @Nullable String value) {
    if (value == null) {
      return null;
    }
    try {
      return this.serializer.parse(value);
    }
    catch (final ParseException | RuntimeException e) {
      log.warn("The peer record {} cannot be read and is dropped: {}", key, e.getMessage());
      return null;
    }
  }

  /**
   * Gives the Redis key of a record.
   *
   * @param entityId the entity identifier
   * @return the key
   */
  private @NonNull String key(final @NonNull EntityID entityId) {
    return this.recordPrefix + Objects.requireNonNull(entityId, "entityId must not be null").getValue();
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
      throw new IllegalStateException("Interrupted while updating a peer record", e);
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
   * The outcome of an attempt to update a record.
   *
   * @param done whether the transaction was carried out
   * @param previous the record that was replaced, or {@code null}
   * @param peer the new record, or {@code null}
   * @param <D> the type of the application's data
   */
  private record Outcome<D>(boolean done, @Nullable PeerRecord<D> previous, @Nullable PeerRecord<D> peer) {
  }

}
