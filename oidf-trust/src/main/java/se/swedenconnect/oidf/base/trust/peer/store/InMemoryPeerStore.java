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
package se.swedenconnect.oidf.base.trust.peer.store;

import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.trust.peer.PeerDataCodec;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.oidf.base.trust.peer.PeerRecordSerializer;
import se.swedenconnect.oidf.base.trust.peer.PeerState;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;

/**
 * A {@link PeerStore} that keeps the records in memory, for an application that runs on one node.
 * <p>
 * Updates are atomic. A record whose removal time has passed is not given when it is read, and is removed when it is
 * updated, which the renewal of the registry does, so that the removal gives an event. The number of not-found records
 * is limited, since anyone can make the registry look up made-up entity identifiers: when the limit
 * is reached, the oldest not-found record is dropped, which only costs a new resolution if the same identifier comes
 * again. Records in the other states are never dropped for size, since they are bounded by the entities of the
 * federation.
 * </p>
 * <p>
 * The store can be backed by a file, so that the peers survive a restart, also when the federation cannot be reached
 * at startup. The file is read when the store is created, leaving out records whose removal time has passed, and
 * written by {@link #flush()} when something has changed, and by {@link #close()}, which an application calls when it
 * stops. The file is replaced atomically.
 * The registry's background methods call {@link #flush()} after each run; changes made since the last write are lost
 * if the application stops without closing the store.
 * </p>
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public class InMemoryPeerStore<D> implements PeerStore<D> {

  /** The default maximum number of not-found records. */
  public static final int DEFAULT_MAX_NOT_FOUND = 10_000;

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(InMemoryPeerStore.class);

  /** The JSON member holding the records in the file. */
  private static final String RECORDS = "records";

  /** The records. */
  private final ConcurrentHashMap<EntityID, PeerRecord<D>> records = new ConcurrentHashMap<>();

  /** The entity identifiers of the not-found records, the oldest first. Guarded by itself. */
  private final Set<EntityID> notFound = new LinkedHashSet<>();

  /** The maximum number of not-found records. */
  private final int maxNotFound;

  /** The file, or {@code null}. */
  private final @Nullable Path file;

  /** Writes and reads the records of the file, or {@code null}. */
  private final @Nullable PeerRecordSerializer<D> serializer;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** Whether something has changed since the file was written. */
  private final AtomicBoolean changed = new AtomicBoolean();

  /** The job lock. */
  private final PeerJobLock jobLock;

  /**
   * Creates a store without a file, holding at most {@value #DEFAULT_MAX_NOT_FOUND} not-found records.
   *
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   */
  public InMemoryPeerStore(final @Nullable ClockSettings clockSettings) {
    this(null, null, null, clockSettings);
  }

  /**
   * Constructor.
   *
   * @param maxNotFound the maximum number of not-found records, or {@code null} for {@value #DEFAULT_MAX_NOT_FOUND}
   * @param file the file that backs the store, or {@code null} for none
   * @param codec the codec for the application's data, needed when a file is given and the records have data, or
   *     {@code null}
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if {@code maxNotFound} is less than 1
   * @throws UncheckedIOException if the file exists but cannot be read
   */
  public InMemoryPeerStore(final @Nullable Integer maxNotFound, final @Nullable Path file,
      final @Nullable PeerDataCodec<D> codec, final @Nullable ClockSettings clockSettings) {
    this.maxNotFound = maxNotFound != null ? maxNotFound : DEFAULT_MAX_NOT_FOUND;
    if (this.maxNotFound < 1) {
      throw new IllegalArgumentException("maxNotFound must be at least 1");
    }
    this.file = file;
    this.serializer = file != null ? new PeerRecordSerializer<>(codec) : null;
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    this.jobLock = new LocalPeerJobLock(this.clockSettings);
    if (this.file != null) {
      this.read();
    }
  }

  /** {@inheritDoc} */
  @Override
  public @Nullable PeerRecord<D> get(final @NonNull EntityID entityId) {
    Objects.requireNonNull(entityId, "entityId must not be null");
    final PeerRecord<D> peer = this.records.get(entityId);
    return peer != null && peer.isRemovable(this.clockSettings.now()) ? null : peer;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull PeerUpdate<D> update(final @NonNull EntityID entityId,
      final @NonNull UnaryOperator<@Nullable PeerRecord<D>> change) {
    Objects.requireNonNull(entityId, "entityId must not be null");
    Objects.requireNonNull(change, "change must not be null");
    final Instant now = this.clockSettings.now();
    final AtomicReference<@Nullable PeerRecord<D>> replaced = new AtomicReference<>();
    final PeerRecord<D> updated = this.records.compute(entityId, (id, current) -> {
      replaced.set(current);
      final PeerRecord<D> next = change.apply(current != null && !current.isRemovable(now) ? current : null);
      if (next != null && !entityId.equals(next.getEntityId())) {
        throw new IllegalArgumentException("A record for %s was given for %s".formatted(next.getEntityId(), id));
      }
      return next != null && next.isRemovable(now) ? null : next;
    });
    this.changed.set(true);
    this.trackNotFound(entityId, updated);
    return new PeerUpdate<>(replaced.get(), updated);
  }

  /** {@inheritDoc} */
  @Override
  public void remove(final @NonNull EntityID entityId) {
    this.update(entityId, current -> null);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull Collection<EntityID> getEntityIds() {
    return List.copyOf(this.records.keySet());
  }

  /**
   * Gives a {@link LocalPeerJobLock}, since the store is not shared between nodes.
   */
  @Override
  public @NonNull PeerJobLock getJobLock() {
    return this.jobLock;
  }

  /**
   * Writes the records to the file, if the store has one and something has changed since it was last written.
   *
   * @throws UncheckedIOException if the file cannot be written
   */
  @Override
  public void flush() {
    if (this.file == null || this.serializer == null || !this.changed.getAndSet(false)) {
      return;
    }
    final Instant now = this.clockSettings.now();
    final List<Object> json = new ArrayList<>();
    for (final PeerRecord<D> peer : this.records.values()) {
      if (!peer.isRemovable(now)) {
        json.add(this.serializer.toJson(peer));
      }
    }
    final Map<String, Object> content = new LinkedHashMap<>();
    content.put(RECORDS, json);
    try {
      final Path directory = Objects.requireNonNull(this.file.toAbsolutePath().getParent(), "file has no directory");
      Files.createDirectories(directory);
      final Path temporary = Files.createTempFile(directory, this.file.getFileName().toString(), ".tmp");
      Files.writeString(temporary, JSONObjectUtils.toJSONString(content), StandardCharsets.UTF_8);
      Files.move(temporary, this.file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
      log.debug("Wrote {} peer record(s) to {}", json.size(), this.file);
    }
    catch (final IOException e) {
      this.changed.set(true);
      throw new UncheckedIOException("The peer records cannot be written to " + this.file, e);
    }
  }

  /**
   * Writes the records to the file, if the store has one. An application calls it when it stops; Spring calls a
   * public {@code close} method of a bean by itself.
   */
  public void close() {
    this.flush();
  }

  /**
   * Gives the number of records, including records whose removal time has passed but that are not yet removed.
   *
   * @return the number of records
   */
  public int size() {
    return this.records.size();
  }

  /**
   * Keeps track of the not-found records, and drops the oldest when there are too many.
   *
   * @param entityId the entity identifier
   * @param peer the new record, or {@code null}
   */
  private void trackNotFound(final @NonNull EntityID entityId, final @Nullable PeerRecord<D> peer) {
    final List<EntityID> dropped = new ArrayList<>();
    synchronized (this.notFound) {
      this.notFound.remove(entityId);
      if (peer != null && peer.getState() == PeerState.NOT_FOUND) {
        this.notFound.add(entityId);
      }
      final Iterator<EntityID> oldest = this.notFound.iterator();
      while (this.notFound.size() > this.maxNotFound && oldest.hasNext()) {
        dropped.add(oldest.next());
        oldest.remove();
      }
    }
    for (final EntityID id : dropped) {
      this.records.computeIfPresent(id, (key, current) -> current.getState() == PeerState.NOT_FOUND ? null : current);
    }
  }

  /**
   * Reads the records from the file, if it exists. An unreadable record is logged and left out.
   *
   * @throws UncheckedIOException if the file exists but cannot be read
   */
  private void read() {
    if (this.file == null || this.serializer == null || !Files.exists(this.file)) {
      return;
    }
    final Instant now = this.clockSettings.now();
    try {
      final Map<String, Object> content = JSONObjectUtils.parse(Files.readString(this.file, StandardCharsets.UTF_8));
      final Map<String, Object>[] array = JSONObjectUtils.getJSONObjectArray(content, RECORDS);
      if (array == null) {
        return;
      }
      for (final Map<String, Object> json : array) {
        try {
          final PeerRecord<D> peer = this.serializer.fromJson(json);
          if (!peer.isRemovable(now)) {
            this.records.put(peer.getEntityId(), peer);
            this.trackNotFound(peer.getEntityId(), peer);
          }
        }
        catch (final ParseException e) {
          log.warn("A peer record in {} cannot be read and is left out: {}", this.file, e.getMessage());
        }
      }
      log.debug("Read {} peer record(s) from {}", this.records.size(), this.file);
    }
    catch (final ParseException e) {
      log.warn("The peer records in {} cannot be read and are ignored: {}", this.file, e.getMessage());
    }
    catch (final IOException e) {
      throw new UncheckedIOException("The peer records cannot be read from " + this.file, e);
    }
  }

}
