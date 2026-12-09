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
package se.swedenconnect.oidf.base.trust.peer;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.keys.EntityJwks;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * What the peer registry holds about a peer, see {@link PeerState} for the states.
 * <p>
 * Every record has the entity identifier, the source it came from, and the application's data. A valid or invalid
 * peer has its effective metadata and the trust mark types assigned to it locally. A federation peer also has the
 * data as it was resolved (the {@link ResolvedEntity}), the verified trust marks it holds, the time of its last
 * resolution and its expiration time: the {@code exp} of its own Entity Configuration.
 * </p>
 * <p>
 * The trust mark types of a peer are those assigned locally, by a plugin or by the source, and those of the verified
 * trust marks that have not expired. A verified trust mark is counted until its own {@code exp}.
 * </p>
 * <p>
 * Records are created by the registry and its sources. An application's own source creates them with
 * {@link #valid(EntityID, String, ResolvedMetadata, Set, PeerData)} and
 * {@link #invalid(EntityID, String, ResolvedMetadata, Set, String, PeerData)}.
 * </p>
 *
 * @author Martin Lindström
 */
public final class PeerRecord {

  /** The name of the source of federation peers. */
  public static final String FEDERATION_SOURCE = "federation";

  /** The entity identifier. */
  private final EntityID entityId;

  /** The state. */
  private final PeerState state;

  /** The name of the source. */
  private final String source;

  /** The effective metadata, or {@code null} for a rejected or not-found peer. */
  private final @Nullable ResolvedMetadata metadata;

  /** The keys of the peer's Entity Type, or {@code null} if they are not resolved or it publishes none. */
  private final @Nullable EntityJwks keys;

  /** The trust mark types assigned locally. */
  private final Set<String> assignedTrustMarkTypes;

  /** The data as resolved, or {@code null} if the peer is not a resolved federation peer. */
  private final @Nullable ResolvedEntity resolvedEntity;

  /** The verified trust marks held. */
  private final List<HeldTrustMark> trustMarks;

  /** The trust mark types that the issuer did not have, with when they were asked for. */
  private final Map<String, Instant> missingTrustMarkTypes;

  /** The time of the last resolution, or {@code null} if the peer is not a federation peer. */
  private final @Nullable Instant resolvedAt;

  /** The expiration time, or {@code null} if the peer does not expire. */
  private final @Nullable Instant expirationTime;

  /** The time after which the record may be removed, or {@code null} if never. */
  private final @Nullable Instant removalTime;

  /** Why the peer is invalid or rejected, or {@code null}. */
  private final @Nullable String reason;

  /** The error code of why the peer is invalid, or {@code null}. */
  private final @Nullable String errorCode;

  /** When an invalid peer is checked again, or {@code null}. */
  private final @Nullable Instant recheckTime;

  /** When the federation stopped knowing the peer, or {@code null} if the peer is not retained. */
  private final @Nullable Instant retainedSince;

  /** The application's data, or {@code null}. */
  private final @Nullable PeerData data;

  /**
   * Constructor.
   *
   * @param entityId the entity identifier
   * @param state the state
   * @param source the name of the source
   * @param metadata the effective metadata, or {@code null} for a rejected or not-found peer
   * @param keys the keys of the peer's Entity Type, or {@code null}
   * @param assignedTrustMarkTypes the trust mark types assigned locally
   * @param resolvedEntity the data as resolved, or {@code null}
   * @param trustMarks the verified trust marks held
   * @param missingTrustMarkTypes the trust mark types that the issuer did not have, with when they were asked for
   * @param resolvedAt the time of the last resolution, or {@code null}
   * @param expirationTime the expiration time, or {@code null} if the peer does not expire
   * @param removalTime the time after which the record may be removed, or {@code null} if never
   * @param reason why the peer is invalid or rejected, or {@code null}
   * @param errorCode the error code of why the peer is invalid, or {@code null} if it is not known, for example when
   *     the application's validator rejected the peer
   * @param recheckTime when an invalid peer is checked again, or {@code null}
   * @param retainedSince when the federation stopped knowing the peer, or {@code null}
   * @param data the application's data, or {@code null}
   * @throws IllegalArgumentException if a valid or invalid peer has no metadata, or an invalid or rejected peer has
   *     no reason
   */
  PeerRecord(final @NonNull EntityID entityId, final @NonNull PeerState state, final @NonNull String source,
      final @Nullable ResolvedMetadata metadata, final @Nullable EntityJwks keys,
      final @NonNull Set<String> assignedTrustMarkTypes, final @Nullable ResolvedEntity resolvedEntity,
      final @NonNull List<HeldTrustMark> trustMarks,
      final @NonNull Map<String, Instant> missingTrustMarkTypes, final @Nullable Instant resolvedAt,
      final @Nullable Instant expirationTime, final @Nullable Instant removalTime, final @Nullable String reason,
      final @Nullable String errorCode, final @Nullable Instant recheckTime, final @Nullable Instant retainedSince,
      final @Nullable PeerData data) {
    this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
    this.state = Objects.requireNonNull(state, "state must not be null");
    this.source = Objects.requireNonNull(source, "source must not be null");
    this.metadata = metadata;
    this.keys = keys;
    this.assignedTrustMarkTypes = Set.copyOf(assignedTrustMarkTypes);
    this.resolvedEntity = resolvedEntity;
    this.trustMarks = List.copyOf(trustMarks);
    this.missingTrustMarkTypes = Map.copyOf(missingTrustMarkTypes);
    this.resolvedAt = resolvedAt;
    this.expirationTime = expirationTime;
    this.removalTime = removalTime;
    this.reason = reason;
    this.errorCode = errorCode;
    this.recheckTime = recheckTime;
    this.retainedSince = retainedSince;
    this.data = data;
    if ((state == PeerState.VALID || state == PeerState.INVALID) && metadata == null) {
      throw new IllegalArgumentException("A valid or invalid peer must have metadata");
    }
    if ((state == PeerState.INVALID || state == PeerState.REJECTED) && reason == null) {
      throw new IllegalArgumentException("An invalid or rejected peer must have a reason");
    }
  }

  /**
   * Creates a valid peer that is not a federation peer, for example for a source of configured peers.
   *
   * @param entityId the entity identifier
   * @param source the name of the source
   * @param metadata the metadata
   * @param trustMarkTypes the trust mark types assigned to the peer
   * @param data the application's data, or {@code null}
   * @return the record
   */
  public static @NonNull PeerRecord valid(final @NonNull EntityID entityId, final @NonNull String source,
      final @NonNull ResolvedMetadata metadata, final @NonNull Set<String> trustMarkTypes,
      final @Nullable PeerData data) {
    return new PeerRecord(entityId, PeerState.VALID, source,
        Objects.requireNonNull(metadata, "metadata must not be null"), null, trustMarkTypes, null, List.of(),
        Map.of(), null, null, null, null, null, null, null, data);
  }

  /**
   * Creates an invalid peer that is not a federation peer.
   *
   * @param entityId the entity identifier
   * @param source the name of the source
   * @param metadata the metadata
   * @param trustMarkTypes the trust mark types assigned to the peer
   * @param reason why the peer is invalid
   * @param data the application's data, or {@code null}
   * @return the record
   */
  public static @NonNull PeerRecord invalid(final @NonNull EntityID entityId, final @NonNull String source,
      final @NonNull ResolvedMetadata metadata, final @NonNull Set<String> trustMarkTypes,
      final @NonNull String reason, final @Nullable PeerData data) {
    return new PeerRecord(entityId, PeerState.INVALID, source,
        Objects.requireNonNull(metadata, "metadata must not be null"), null, trustMarkTypes, null, List.of(),
        Map.of(), null, null, null, Objects.requireNonNull(reason, "reason must not be null"), null, null, null, data);
  }

  /**
   * Gets the entity identifier.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Gets the state.
   *
   * @return the state
   */
  public @NonNull PeerState getState() {
    return this.state;
  }

  /**
   * Gets the name of the source the peer came from, {@link #FEDERATION_SOURCE} for a federation peer.
   *
   * @return the name of the source
   */
  public @NonNull String getSource() {
    return this.source;
  }

  /**
   * Tells whether the peer came from the federation.
   *
   * @return whether the peer is a federation peer
   */
  public boolean isFederationPeer() {
    return FEDERATION_SOURCE.equals(this.source);
  }

  /**
   * Gets the effective metadata: for a federation peer, the resolved metadata as changed by the plugins.
   *
   * @return the metadata, or {@code null} for a rejected or not-found peer
   */
  public @Nullable ResolvedMetadata getMetadata() {
    return this.metadata;
  }

  /**
   * Gets the keys of the peer's Entity Type, as resolved by the registry. They are also in the effective metadata of
   * that Entity Type, as its {@code jwks}.
   *
   * @return the keys, or {@code null} if the peer is not valid or invalid, its metadata publishes no keys, or they
   *     could not be obtained
   */
  public @Nullable EntityJwks getKeys() {
    return this.keys;
  }

  /**
   * Gets the trust mark types of the peer: those assigned locally, and those of the verified trust marks it holds. A
   * record read from the {@link PeerRegistry} holds no trust marks that have expired.
   *
   * @return the trust mark types
   */
  public @NonNull Set<String> getTrustMarkTypes() {
    final Set<String> types = new LinkedHashSet<>(this.assignedTrustMarkTypes);
    this.trustMarks.stream().map(HeldTrustMark::getTrustMarkType).forEach(types::add);
    return Set.copyOf(types);
  }

  /**
   * Gets the trust mark types assigned locally, by a plugin or by the source. They have no trust mark JWT.
   *
   * @return the trust mark types
   */
  public @NonNull Set<String> getAssignedTrustMarkTypes() {
    return this.assignedTrustMarkTypes;
  }

  /**
   * Gets the data of a federation peer as it was resolved.
   *
   * @return the resolved entity, or {@code null} if the peer is not a resolved federation peer
   */
  public @Nullable ResolvedEntity getResolvedEntity() {
    return this.resolvedEntity;
  }

  /**
   * Gets the verified trust marks held, also those that have expired since they were stored.
   *
   * @return the trust marks
   */
  public @NonNull List<HeldTrustMark> getTrustMarks() {
    return this.trustMarks;
  }

  /**
   * Gets the trust mark types that the issuer did not have when they were asked for outside resolution, with when
   * they were asked for.
   *
   * @return the trust mark types
   */
  public @NonNull Map<String, Instant> getMissingTrustMarkTypes() {
    return this.missingTrustMarkTypes;
  }

  /**
   * Gets the time of the last resolution of a federation peer.
   *
   * @return the time, or {@code null} if the peer is not a federation peer
   */
  public @Nullable Instant getResolvedAt() {
    return this.resolvedAt;
  }

  /**
   * Gets the expiration time: for a federation peer, the {@code exp} of its own Entity Configuration.
   *
   * @return the expiration time, or {@code null} if the peer does not expire
   */
  public @Nullable Instant getExpirationTime() {
    return this.expirationTime;
  }

  /**
   * Gets the time after which the record may be removed from a store.
   *
   * @return the time, or {@code null} if the record is never removed for its age
   */
  public @Nullable Instant getRemovalTime() {
    return this.removalTime;
  }

  /**
   * Tells whether the record may be removed from a store.
   *
   * @param now the current time
   * @return whether the removal time has passed
   */
  public boolean isRemovable(final @NonNull Instant now) {
    return this.removalTime != null && !now.isBefore(this.removalTime);
  }

  /**
   * Gets why the peer is invalid or rejected.
   *
   * @return the reason, or {@code null}
   */
  public @Nullable String getReason() {
    return this.reason;
  }

  /**
   * Gets the error code of why the peer is invalid, see {@link se.swedenconnect.oidf.base.ErrorCodes}.
   *
   * @return the error code, or {@code null} if it is not known, for example when the application's validator
   *     rejected the peer
   */
  public @Nullable String getErrorCode() {
    return this.errorCode;
  }

  /**
   * Gets when an invalid peer is checked again, earlier than at its next renewal.
   *
   * @return the time, or {@code null}
   */
  public @Nullable Instant getRecheckTime() {
    return this.recheckTime;
  }

  /**
   * Gets when the federation stopped knowing a peer that is kept until it expires.
   *
   * @return the time, or {@code null} if the peer is not retained
   */
  public @Nullable Instant getRetainedSince() {
    return this.retainedSince;
  }

  /**
   * Tells whether the peer is kept although the federation no longer knows it.
   *
   * @return whether the peer is retained
   */
  public boolean isRetained() {
    return this.retainedSince != null;
  }

  /**
   * Gets the application's data.
   *
   * @return the data, or {@code null}
   */
  public @Nullable PeerData getData() {
    return this.data;
  }

  /**
   * Gets the application's data as the application's own class.
   *
   * @param <T> the application's class
   * @param type the application's class
   * @return the data, or {@code null} if there is none
   * @throws IllegalStateException if the data is of another class
   */
  public <T extends PeerData> @Nullable T getData(final @NonNull Class<T> type) throws IllegalStateException {
    Objects.requireNonNull(type, "type must not be null");
    if (this.data == null) {
      return null;
    }
    if (!type.isInstance(this.data)) {
      throw new IllegalStateException("The data of %s is a %s, not a %s"
          .formatted(this.entityId, this.data.getClass().getName(), type.getName()));
    }
    return type.cast(this.data);
  }

  /**
   * Gives a copy with other application data.
   *
   * @param newData the data, or {@code null}
   * @return the copy
   */
  @NonNull PeerRecord withData(final @Nullable PeerData newData) {
    return new PeerRecord(this.entityId, this.state, this.source, this.metadata, this.keys,
        this.assignedTrustMarkTypes, this.resolvedEntity, this.trustMarks, this.missingTrustMarkTypes, this.resolvedAt,
        this.expirationTime, this.removalTime, this.reason, this.errorCode, this.recheckTime, this.retainedSince,
        newData);
  }

  /**
   * Gives the record without the held trust marks that have expired.
   *
   * @param now the current time
   * @return the record itself if no trust mark has expired, or a copy without the expired ones
   */
  @NonNull PeerRecord withoutExpiredTrustMarks(final @NonNull Instant now) {
    if (this.trustMarks.stream().noneMatch(t -> t.isExpired(now))) {
      return this;
    }
    return this.withTrustMarks(this.trustMarks.stream().filter(t -> !t.isExpired(now)).toList(),
        this.missingTrustMarkTypes);
  }

  /**
   * Gives a copy with other held trust marks and missing trust mark types.
   *
   * @param newTrustMarks the held trust marks
   * @param newMissing the missing trust mark types
   * @return the copy
   */
  @NonNull PeerRecord withTrustMarks(final @NonNull List<HeldTrustMark> newTrustMarks,
      final @NonNull Map<String, Instant> newMissing) {
    return new PeerRecord(this.entityId, this.state, this.source, this.metadata, this.keys,
        this.assignedTrustMarkTypes, this.resolvedEntity, newTrustMarks, newMissing, this.resolvedAt,
        this.expirationTime, this.removalTime, this.reason, this.errorCode, this.recheckTime, this.retainedSince,
        this.data);
  }

  /**
   * Gives a copy that is retained: kept, although the federation no longer knows the peer, until it expires.
   *
   * @param since when the federation stopped knowing the peer
   * @return the copy
   */
  @NonNull PeerRecord retained(final @NonNull Instant since) {
    return new PeerRecord(this.entityId, this.state, this.source, this.metadata, this.keys,
        this.assignedTrustMarkTypes, this.resolvedEntity, this.trustMarks, this.missingTrustMarkTypes, this.resolvedAt,
        this.expirationTime, this.expirationTime, this.reason, this.errorCode, this.recheckTime, since, this.data);
  }

  /**
   * Gives a copy in the state {@link PeerState#REJECTED}, holding only the reason, for a peer that a filter rejects
   * when it is read.
   *
   * @param rejection why the peer is rejected
   * @return the copy
   */
  @NonNull PeerRecord rejected(final @NonNull String rejection) {
    return new PeerRecord(this.entityId, PeerState.REJECTED, this.source, null, null, Set.of(), null, List.of(),
        Map.of(), this.resolvedAt, null, this.removalTime, rejection, null, null, null, null);
  }

  /**
   * Gives the entity identifier, the state and the source, for logging.
   */
  @Override
  public @NonNull String toString() {
    return "PeerRecord[%s, %s, %s%s]".formatted(this.entityId, this.state, this.source,
        this.reason != null ? ", " + this.reason : "");
  }

}
