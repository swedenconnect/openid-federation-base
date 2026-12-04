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
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.keys.EntityJwks;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TrustedEntity;
import se.swedenconnect.oidf.base.trust.event.PeerAddedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerInvalidEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRegistryListener;
import se.swedenconnect.oidf.base.trust.event.PeerRemovedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRetainedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerTrustMarkInactiveEvent;
import se.swedenconnect.oidf.base.trust.event.PeerUpdatedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerValidAgainEvent;
import se.swedenconnect.oidf.base.trust.peer.resolve.PeerResolutionException;
import se.swedenconnect.oidf.base.trust.peer.resolve.PeerResolver;
import se.swedenconnect.oidf.base.trust.peer.store.PeerStore;
import se.swedenconnect.oidf.base.trust.peer.store.PeerUpdate;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkCollector;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.function.UnaryOperator;

/**
 * The {@link PeerSource} of federation peers: entities resolved in the federation, kept in a {@link PeerStore}.
 * <p>
 * A peer that is not held is resolved when it is looked up, unless that is turned off. The Trust Anchors are tried in
 * the configured order, and the next is asked only when the federation does not know the peer under the one before;
 * a failure stops the search. A resolved peer goes through the plugins, the resolution of its keys, the filters of the
 * registry and the validator, and is stored as valid, invalid or rejected. A peer the federation does not know is
 * stored as not found for a while, and a held peer the federation no longer knows is kept until it expires, marked as
 * retained, or becomes not found at once, as configured. A failure never changes a record. The records the source
 * gives hold no trust marks that have expired.
 * </p>
 * <p>
 * A peer expires at the {@code exp} of its own Entity Configuration. When it is read after that, within the
 * configured threshold, it is resolved again at once; if that fails, the old record is used, and reads do not try
 * again until the retry delay has passed. Past the threshold the record is gone. An invalid peer with an earlier
 * recheck time is resolved again on read once that time has passed.
 * </p>
 * <p>
 * The keys of the peer's Entity Type are resolved with a {@link JwksResolver} from the effective metadata, after the
 * plugins, each time the peer is evaluated. In the effective metadata of that Entity Type, the {@code jwks} is set to
 * the keys, and the {@code jwks_uri} and {@code signed_jwks_uri} are removed; {@link PeerRecord#getKeys()} tells how
 * and when they were obtained. Metadata that publishes no keys is left as it is. If the keys cannot be obtained, the
 * keys held before are kept if they were fetched from the same URL; otherwise the peer is invalid, and is checked again
 * after the retry delay. When a token names a key identifier that is not among the keys, {@link #refreshKeys(EntityID,
 * String)} gets them again.
 * </p>
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public class FederationPeerSource<D> implements PeerSource<D> {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(FederationPeerSource.class);

  /** The Entity Type of the peers. */
  private final EntityType entityType;

  /** The trusted entities. */
  private final EntityTrust entityTrust;

  /** The Trust Anchors, in the order of preference. */
  private final List<EntityID> trustAnchors;

  /** Resolves peers. */
  private final PeerResolver resolver;

  /** Resolves the keys of the peers. */
  private final JwksResolver jwksResolver;

  /** The store. */
  private final PeerStore<D> store;

  /** The validator, or {@code null}. */
  private final @Nullable PeerValidator<D> validator;

  /** The plugins. */
  private final List<PeerPlugin> plugins;

  /** Fetches trust marks outside resolution, or {@code null}. */
  private final @Nullable TrustMarkCollector trustMarkCollector;

  /** The settings. */
  private final FederationPeerSettings settings;

  /** The listeners. */
  private final FederationListeners listeners;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** The filter of the registry. */
  private volatile PeerFilter filter = PeerFilter.acceptAll();

  /** The resolutions in progress on this node. */
  private final ConcurrentHashMap<EntityID, CompletableFuture<PeerRecord<D>>> resolutions = new ConcurrentHashMap<>();

  /** When a resolution of an expired peer last failed on this node. */
  private final ConcurrentHashMap<EntityID, Instant> failedAttempts = new ConcurrentHashMap<>();

  /**
   * Constructor.
   *
   * @param entityType the Entity Type of the peers
   * @param entityTrust the trusted entities
   * @param trustAnchors the Trust Anchors to resolve against, in the order of preference, or {@code null} for the
   *     trusted entities of {@code entityTrust} in their order
   * @param resolver resolves the peers
   * @param jwksResolver resolves the keys of the peers
   * @param store keeps the records
   * @param validator the application's check of a peer, or {@code null} to accept every peer with no data
   * @param plugins the plugins, run in their order, or {@code null} for none
   * @param trustMarkCollector fetches trust marks outside resolution, or {@code null} if that is not used
   * @param settings the settings, or {@code null} for {@link FederationPeerSettings#defaults()}
   * @param listeners the listeners, of which the source calls the {@link PeerRegistryListener}s, or {@code null} for
   *     none
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if a Trust Anchor is not a trusted entity of {@code entityTrust}
   */
  public FederationPeerSource(final @NonNull EntityType entityType, final @NonNull EntityTrust entityTrust,
      final @Nullable List<EntityID> trustAnchors, final @NonNull PeerResolver resolver,
      final @NonNull JwksResolver jwksResolver, final @NonNull PeerStore<D> store,
      final @Nullable PeerValidator<D> validator,
      final @Nullable List<PeerPlugin> plugins, final @Nullable TrustMarkCollector trustMarkCollector,
      final @Nullable FederationPeerSettings settings, final @Nullable FederationListeners listeners,
      final @Nullable ClockSettings clockSettings) {
    this.entityType = Objects.requireNonNull(entityType, "entityType must not be null");
    this.entityTrust = Objects.requireNonNull(entityTrust, "entityTrust must not be null");
    this.trustAnchors = trustAnchors != null
        ? List.copyOf(trustAnchors)
        : entityTrust.getTrustedEntities().stream().map(TrustedEntity::getEntityId).toList();
    for (final EntityID trustAnchor : this.trustAnchors) {
      if (entityTrust.getTrustedEntity(trustAnchor) == null) {
        throw new IllegalArgumentException("The Trust Anchor %s is not a trusted entity of '%s'"
            .formatted(trustAnchor, entityTrust.getName()));
      }
    }
    this.resolver = Objects.requireNonNull(resolver, "resolver must not be null");
    this.jwksResolver = Objects.requireNonNull(jwksResolver, "jwksResolver must not be null");
    this.store = Objects.requireNonNull(store, "store must not be null");
    this.validator = validator;
    this.plugins = plugins != null ? List.copyOf(plugins) : List.of();
    this.trustMarkCollector = trustMarkCollector;
    this.settings = settings != null ? settings : FederationPeerSettings.defaults();
    this.listeners = listeners != null ? listeners : new FederationListeners();
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Creates a builder.
   *
   * @param entityType the Entity Type of the peers
   * @param entityTrust the trusted entities
   * @param resolver resolves the peers
   * @param jwksResolver resolves the keys of the peers
   * @param store keeps the records
   * @param <D> the type of the application's data
   * @return the builder
   */
  public static <D> @NonNull Builder<D> builder(final @NonNull EntityType entityType,
      final @NonNull EntityTrust entityTrust, final @NonNull PeerResolver resolver,
      final @NonNull JwksResolver jwksResolver, final @NonNull PeerStore<D> store) {
    return new Builder<>(entityType, entityTrust, resolver, jwksResolver, store);
  }

  /**
   * Gives {@link PeerRecord#FEDERATION_SOURCE}.
   */
  @Override
  public @NonNull String getName() {
    return PeerRecord.FEDERATION_SOURCE;
  }

  /**
   * Gets the record of a peer, resolving it if it is not held and resolving on a miss is turned on, or if its data has
   * expired or an invalid peer is due to be checked again. A failed resolution of a held peer gives its old record.
   *
   * @param entityId the entity identifier
   * @return the record, or {@code null} if the peer is not held and resolving on a miss is turned off
   * @throws PeerRegistryException if a peer that is not held could not be resolved
   */
  @Override
  public @Nullable PeerRecord<D> get(final @NonNull EntityID entityId) throws PeerRegistryException {
    final PeerRecord<D> peer = this.read(entityId);
    return peer != null ? this.current(peer) : null;
  }

  /**
   * Gets the record of a peer, as {@link #get(EntityID)} does, but with the trust marks that have expired.
   *
   * @param entityId the entity identifier
   * @return the record, or {@code null}
   * @throws PeerRegistryException if a peer that is not held could not be resolved
   */
  private @Nullable PeerRecord<D> read(final @NonNull EntityID entityId) throws PeerRegistryException {
    Objects.requireNonNull(entityId, "entityId must not be null");
    final PeerRecord<D> peer = this.store.get(entityId);
    if (peer == null) {
      return this.settings.isResolveOnMiss() ? this.resolve(entityId, null) : null;
    }
    if (peer.getState() != PeerState.VALID && peer.getState() != PeerState.INVALID) {
      return peer;
    }
    final Instant now = this.clockSettings.now();
    final boolean expired = peer.getExpirationTime() != null && !now.isBefore(peer.getExpirationTime());
    final boolean recheck = peer.getRecheckTime() != null && !now.isBefore(peer.getRecheckTime());
    if (!expired && !recheck) {
      return peer;
    }
    final Instant failed = this.failedAttempts.get(entityId);
    if (failed != null && now.isBefore(failed.plus(this.settings.getRetryDelay()))) {
      return peer;
    }
    try {
      return this.resolve(entityId, null);
    }
    catch (final PeerRegistryException e) {
      log.debug("Resolving {} again failed, the held record is used: {}", entityId, e.getMessage());
      return peer;
    }
  }

  /**
   * Gets the records of all peers held now, without resolving anything.
   */
  @Override
  public @NonNull Collection<PeerRecord<D>> getAll() {
    final List<PeerRecord<D>> peers = new ArrayList<>();
    for (final EntityID entityId : this.store.getEntityIds()) {
      final PeerRecord<D> peer = this.store.get(entityId);
      if (peer != null) {
        peers.add(peer);
      }
    }
    return peers;
  }

  /**
   * Resolves a peer now and stores the result, whether it is held or not. Simultaneous resolutions of the same peer
   * on this node share one resolution.
   *
   * @param entityId the entity identifier
   * @param knownPath a path from a Trust Anchor down to the peer's immediate superior, to try first, or {@code null}
   * @return the new record
   * @throws PeerRegistryException if it could not be found out whether the federation knows the peer; the record is
   *     then left as it was
   */
  public @NonNull PeerRecord<D> resolve(final @NonNull EntityID entityId, final @Nullable List<EntityID> knownPath)
      throws PeerRegistryException {
    Objects.requireNonNull(entityId, "entityId must not be null");
    final CompletableFuture<PeerRecord<D>> future = new CompletableFuture<>();
    final CompletableFuture<PeerRecord<D>> ongoing = this.resolutions.putIfAbsent(entityId, future);
    if (ongoing != null) {
      return this.current(await(entityId, ongoing));
    }
    try {
      final PeerRecord<D> peer = this.doResolve(entityId, knownPath);
      future.complete(peer);
      return this.current(peer);
    }
    catch (final PeerRegistryException | RuntimeException e) {
      future.completeExceptionally(e);
      throw e;
    }
    finally {
      this.resolutions.remove(entityId, future);
    }
  }

  /**
   * Fetches a trust mark for a valid or invalid federation peer from its issuer, outside resolution. A trust mark the
   * peer already holds is not fetched again. A type the issuer did not have is remembered, and not asked for again
   * until the configured time has passed. A failure is not remembered.
   *
   * @param entityId the entity identifier
   * @param type the trust mark type
   * @return the record, with the trust mark if one was obtained, or {@code null} if the peer is not held
   * @throws PeerRegistryException if the peer could not be resolved, or the issuer could not be asked
   * @throws IllegalStateException if the source has no trust mark collector
   */
  public @Nullable PeerRecord<D> requestTrustMark(final @NonNull EntityID entityId, final @NonNull String type)
      throws PeerRegistryException {
    Objects.requireNonNull(type, "type must not be null");
    final PeerRecord<D> peer = this.get(entityId);
    if (peer == null || peer.getResolvedEntity() == null
        || peer.getState() != PeerState.VALID && peer.getState() != PeerState.INVALID) {
      return peer;
    }
    final Instant now = this.clockSettings.now();
    if (peer.getTrustMarkTypes().contains(type)) {
      return peer;
    }
    final Instant missing = peer.getMissingTrustMarkTypes().get(type);
    if (missing != null && now.isBefore(missing.plus(this.settings.getMissingTrustMarkTime()))) {
      return peer;
    }
    if (this.trustMarkCollector == null) {
      throw new IllegalStateException("No trust mark collector is configured, so trust marks cannot be requested");
    }
    final Optional<TrustMarkJwt> trustMark;
    try {
      trustMark = this.trustMarkCollector.fetch(peer.getResolvedEntity().getTrustChain(), this.entityTrust, type,
          null);
    }
    catch (final FederationException e) {
      throw new PeerRegistryException("The trust mark of type %s for %s could not be requested: %s"
          .formatted(type, entityId, e.getMessage()), e);
    }
    final PeerRecord<D> updated = this.update(entityId, current -> {
      if (current == null || current.getState() != PeerState.VALID && current.getState() != PeerState.INVALID) {
        return current;
      }
      final List<HeldTrustMark> trustMarks = new ArrayList<>(current.getTrustMarks());
      final Map<String, Instant> missingTypes = new HashMap<>(current.getMissingTrustMarkTypes());
      if (trustMark.isPresent()) {
        trustMarks.add(new HeldTrustMark(trustMark.get(), true, null));
        missingTypes.remove(type);
      }
      else {
        missingTypes.put(type, now);
      }
      return current.withTrustMarks(trustMarks, missingTypes);
    });
    log.debug("Requested a trust mark of type {} for {}: {}", type, entityId,
        trustMark.isPresent() ? "obtained" : "not issued");
    return updated != null ? this.current(updated) : null;
  }

  /**
   * Changes the application's data of a peer atomically.
   *
   * @param entityId the entity identifier
   * @param change gives the new data from the current data
   * @return the new record, or {@code null} if the peer is not held
   */
  public @Nullable PeerRecord<D> updateData(final @NonNull EntityID entityId,
      final @NonNull UnaryOperator<@Nullable D> change) {
    Objects.requireNonNull(change, "change must not be null");
    final PeerRecord<D> updated = this.update(entityId,
        current -> current != null ? current.withData(change.apply(current.getData())) : null);
    return updated != null ? this.current(updated) : null;
  }

  /**
   * Gets the keys of a peer again, after a token arrived with a key identifier that is not among them. The keys are
   * fetched again with {@link JwksResolver#refresh(EntityJwks, EntityID, Map, com.nimbusds.jose.jwk.JWKSet)}, which
   * does not fetch sooner than a minimum time after they were obtained. New keys are written into the effective
   * metadata, and the peer goes through the filter and the validator again.
   *
   * @param entityId the entity identifier
   * @param kid the key identifier that was not found
   * @return the record, unchanged if the keys already hold the key identifier, the peer is not a valid or invalid
   *     federation peer, it has no keys, or the keys were not fetched again; or {@code null} if the peer is not held
   */
  public @Nullable PeerRecord<D> refreshKeys(final @NonNull EntityID entityId, final @NonNull String kid) {
    Objects.requireNonNull(kid, "kid must not be null");
    final PeerRecord<D> peer = this.store.get(Objects.requireNonNull(entityId, "entityId must not be null"));
    if (peer == null || peer.getKeys() == null || peer.getKeys().hasKey(kid) || peer.getResolvedEntity() == null
        || peer.getResolvedAt() == null || peer.getState() != PeerState.VALID && peer.getState() != PeerState.INVALID) {
      return peer != null ? this.current(peer) : null;
    }
    final ResolvedEntity resolved = peer.getResolvedEntity();
    final Map<String, Object> typeMetadata =
        this.applyPlugins(entityId, resolved).metadata().getMetadata(this.entityType);
    if (typeMetadata == null || !JwksResolver.publishesKeys(typeMetadata)) {
      return this.current(peer);
    }
    final EntityJwks keys = this.jwksResolver.refresh(peer.getKeys(), entityId, typeMetadata,
        resolved.getTrustChain().getSubjectConfiguration().getJwks());
    if (keys == peer.getKeys()) {
      return this.current(peer);
    }
    log.debug("Got the keys of {} again, since the key identifier {} was not among them", entityId, kid);
    final Instant now = this.clockSettings.now();
    final PeerRecord<D> candidate = this.evaluate(entityId, resolved, peer, now, peer.getResolvedAt(),
        peer.getRetainedSince(), keys);
    final PeerRecord<D> updated = this.update(entityId, latest ->
        latest != null && peer.getResolvedAt().equals(latest.getResolvedAt())
            ? carryOver(candidate, latest, now)
            : latest);
    return updated != null ? this.current(updated) : null;
  }

  /**
   * Changes a record in the store, and publishes the events of the change once it is stored.
   *
   * @param entityId the entity identifier
   * @param change gives the new record from the current one
   * @return the new record, or {@code null} if it was removed
   */
  private @Nullable PeerRecord<D> update(final @NonNull EntityID entityId,
      final @NonNull UnaryOperator<@Nullable PeerRecord<D>> change) {
    return this.updateRecord(entityId, change).getCurrent();
  }

  /**
   * Changes a record in the store, and publishes the events of the change once it is stored.
   *
   * @param entityId the entity identifier
   * @param change gives the new record from the current one
   * @return the record that was replaced and the new record
   */
  @NonNull PeerUpdate<D> updateRecord(final @NonNull EntityID entityId,
      final @NonNull UnaryOperator<@Nullable PeerRecord<D>> change) {
    final PeerUpdate<D> update = this.store.update(entityId, change);
    if (this.listeners.hasListeners(PeerRegistryListener.class)) {
      this.publish(update);
    }
    return update;
  }

  /**
   * Removes a record whose removal time has passed, so that the removal of a held peer gives an event. A record that
   * may still be used is left as it is.
   *
   * @param entityId the entity identifier
   */
  void removeExpired(final @NonNull EntityID entityId) {
    this.update(entityId, current -> current);
  }

  /**
   * Publishes that a held trust mark was found not active by a status check and removed.
   *
   * @param update the change that removed the trust mark
   * @param trustMark the trust mark
   * @param status the status the issuer gave
   */
  void trustMarkInactive(final @NonNull PeerUpdate<D> update, final @NonNull TrustMarkJwt trustMark,
      final @NonNull String status) {
    final PeerRecord<D> previous = update.getPrevious();
    final PeerRecord<D> current = update.getCurrent();
    final String serialized = trustMark.serialize();
    if (previous == null || current == null
        || previous.getTrustMarks().stream().noneMatch(t -> serialized.equals(t.getTrustMark().serialize()))
        || current.getTrustMarks().stream().anyMatch(t -> serialized.equals(t.getTrustMark().serialize()))) {
      return;
    }
    log.info("The trust mark of type {} from {} held by the peer {} ({}) is removed, its status is {}",
        trustMark.getTrustMarkType(), trustMark.getIssuer(), current.getEntityId(), this.entityType.getValue(), status);
    this.listeners.publish(PeerRegistryListener.class,
        () -> new PeerTrustMarkInactiveEvent(this.clockSettings.now(), this.entityType, current, trustMark, status),
        PeerRegistryListener::onPeerTrustMarkInactive);
  }

  /**
   * Publishes the events of a stored change, from the record it replaced and the new record. A replaced record whose
   * removal time had passed was gone already, and its removal is published first.
   *
   * @param update the change
   */
  private void publish(final @NonNull PeerUpdate<D> update) {
    final Instant now = this.clockSettings.now();
    PeerRecord<D> previous = update.getPrevious();
    final PeerRecord<D> current = update.getCurrent();
    if (isHeld(previous) && previous.isRemovable(now)) {
      this.publishRemoved(previous, "Expired");
      previous = null;
    }
    if (isHeld(previous) && !isHeld(current)) {
      this.publishRemoved(previous, current == null
          ? "Expired"
          : current.getState() == PeerState.NOT_FOUND
              ? "Not known by the federation"
              : Objects.requireNonNullElse(current.getReason(), "Rejected"));
      return;
    }
    if (!isHeld(current)) {
      return;
    }
    if (current.getState() == PeerState.VALID && !isHeld(previous)) {
      log.info("Added the peer {} ({}) from the source {}", current.getEntityId(), this.entityType.getValue(),
          current.getSource());
      this.listeners.publish(PeerRegistryListener.class,
          () -> new PeerAddedEvent(now, this.entityType, current), PeerRegistryListener::onPeerAdded);
    }
    if (current.getState() == PeerState.INVALID && (previous == null || previous.getState() != PeerState.INVALID)) {
      log.info("The peer {} ({}) is invalid: {}", current.getEntityId(), this.entityType.getValue(),
          current.getReason());
      this.listeners.publish(PeerRegistryListener.class,
          () -> new PeerInvalidEvent(now, this.entityType, current, Objects.requireNonNull(current.getReason())),
          PeerRegistryListener::onPeerInvalid);
    }
    if (!isHeld(previous)) {
      return;
    }
    if (previous.getState() == PeerState.INVALID && current.getState() == PeerState.VALID) {
      log.info("The peer {} ({}) is valid again", current.getEntityId(), this.entityType.getValue());
      this.listeners.publish(PeerRegistryListener.class,
          () -> new PeerValidAgainEvent(now, this.entityType, current), PeerRegistryListener::onPeerValidAgain);
    }
    if (current.isRetained() && !previous.isRetained()) {
      log.info("The peer {} ({}) is no longer known by the federation, and is kept until it expires at {}",
          current.getEntityId(), this.entityType.getValue(), current.getExpirationTime());
      this.listeners.publish(PeerRegistryListener.class,
          () -> new PeerRetainedEvent(now, this.entityType, current), PeerRegistryListener::onPeerRetained);
    }
    if (previous.getState() == current.getState()) {
      final Set<PeerUpdatedEvent.Change> changes = changes(previous, current, now);
      if (!changes.isEmpty()) {
        log.debug("The peer {} ({}) is updated: {}", current.getEntityId(), this.entityType.getValue(), changes);
        this.listeners.publish(PeerRegistryListener.class,
            () -> new PeerUpdatedEvent(now, this.entityType, current, changes), PeerRegistryListener::onPeerUpdated);
      }
    }
  }

  /**
   * Publishes that a held peer was removed.
   *
   * @param removed the removed record
   * @param reason why it was removed
   */
  private void publishRemoved(final @NonNull PeerRecord<D> removed, final @NonNull String reason) {
    log.info("Removed the peer {} ({}): {}", removed.getEntityId(), this.entityType.getValue(), reason);
    this.listeners.publish(PeerRegistryListener.class,
        () -> new PeerRemovedEvent(this.clockSettings.now(), this.entityType, removed, reason),
        PeerRegistryListener::onPeerRemoved);
  }

  /**
   * Gives what changed between two records of a peer in the same state.
   *
   * @param previous the record before
   * @param current the record now
   * @param now the current time
   * @param <D> the type of the application's data
   * @return the changes
   */
  private static <D> @NonNull Set<PeerUpdatedEvent.Change> changes(final @NonNull PeerRecord<D> previous,
      final @NonNull PeerRecord<D> current, final @NonNull Instant now) {
    final Set<PeerUpdatedEvent.Change> changes = EnumSet.noneOf(PeerUpdatedEvent.Change.class);
    if (!Objects.equals(metadataOf(previous), metadataOf(current))) {
      changes.add(PeerUpdatedEvent.Change.METADATA);
    }
    if (!Objects.equals(keysOf(previous), keysOf(current))) {
      changes.add(PeerUpdatedEvent.Change.KEYS);
    }
    if (!previous.withoutExpiredTrustMarks(now).getTrustMarkTypes()
        .equals(current.withoutExpiredTrustMarks(now).getTrustMarkTypes())) {
      changes.add(PeerUpdatedEvent.Change.TRUST_MARKS);
    }
    if (!Objects.equals(previous.getReason(), current.getReason())) {
      changes.add(PeerUpdatedEvent.Change.REASON);
    }
    return changes;
  }

  /**
   * Gives the metadata of a record, for comparison.
   *
   * @param peer the record
   * @return the metadata, or {@code null}
   */
  private static @Nullable Map<String, Map<String, Object>> metadataOf(final @NonNull PeerRecord<?> peer) {
    return peer.getMetadata() != null ? peer.getMetadata().getMetadata() : null;
  }

  /**
   * Gives the keys of a record, for comparison.
   *
   * @param peer the record
   * @return the keys as JSON, or {@code null}
   */
  private static @Nullable Map<String, Object> keysOf(final @NonNull PeerRecord<?> peer) {
    return peer.getKeys() != null ? peer.getKeys().getKeys().toJSONObject(true) : null;
  }

  /**
   * Tells whether a record is of a held peer: valid or invalid.
   *
   * @param peer the record, or {@code null}
   * @return whether the peer is held
   */
  private static boolean isHeld(final @Nullable PeerRecord<?> peer) {
    return peer != null && (peer.getState() == PeerState.VALID || peer.getState() == PeerState.INVALID);
  }

  /**
   * Gets the store.
   *
   * @return the store
   */
  @NonNull PeerStore<D> getStore() {
    return this.store;
  }

  /**
   * Gets the trusted entities.
   *
   * @return the trusted entities
   */
  @NonNull EntityTrust getEntityTrust() {
    return this.entityTrust;
  }

  /**
   * Gets the trust mark collector.
   *
   * @return the trust mark collector, or {@code null}
   */
  @Nullable TrustMarkCollector getTrustMarkCollector() {
    return this.trustMarkCollector;
  }

  /**
   * Gets the Entity Type of the peers.
   *
   * @return the Entity Type
   */
  public @NonNull EntityType getEntityType() {
    return this.entityType;
  }

  /**
   * Assigns the filter of the registry. Called by the registry the source is given to.
   *
   * @param filter the filter
   */
  void setFilter(final @NonNull PeerFilter filter) {
    this.filter = Objects.requireNonNull(filter, "filter must not be null");
  }

  /**
   * Gives a record as it is now, without the trust marks that have expired.
   *
   * @param peer the record
   * @return the current record
   */
  private @NonNull PeerRecord<D> current(final @NonNull PeerRecord<D> peer) {
    return peer.withoutExpiredTrustMarks(this.clockSettings.now());
  }

  /**
   * Resolves a peer against the Trust Anchors in turn, and stores the result.
   *
   * @param entityId the entity identifier
   * @param knownPath a known path, or {@code null}
   * @return the new record
   * @throws PeerRegistryException if it could not be found out
   */
  private @NonNull PeerRecord<D> doResolve(final @NonNull EntityID entityId, final @Nullable List<EntityID> knownPath)
      throws PeerRegistryException {
    log.debug("Resolving the peer {} ({}) under the Trust Anchors {}{}", entityId, this.entityType.getValue(),
        this.trustAnchors, knownPath != null ? " with the known path " + knownPath : "");
    final PeerRecord<D> previous = this.store.get(entityId);
    ResolvedEntity resolved = null;
    for (final EntityID trustAnchor : this.trustAnchors) {
      try {
        resolved = this.resolver.resolve(entityId, trustAnchor, this.entityType, knownPath);
      }
      catch (final PeerResolutionException e) {
        this.failedAttempts.put(entityId, this.clockSettings.now());
        throw new PeerRegistryException("%s could not be resolved: %s".formatted(entityId, e.getMessage()), e);
      }
      if (resolved != null) {
        break;
      }
    }
    this.failedAttempts.remove(entityId);
    final Instant now = this.clockSettings.now();
    final PeerRecord<D> updated;
    if (resolved == null) {
      log.debug("{} is not known under any of the Trust Anchors {}", entityId, this.trustAnchors);
      updated = this.update(entityId, current -> this.notFound(entityId, current, now));
    }
    else {
      final PeerRecord<D> candidate = this.evaluate(entityId, resolved, previous, now, now, null, null);
      updated = this.update(entityId, current -> carryOver(candidate, current, now));
    }
    return Objects.requireNonNull(updated, "The store removed the new record of " + entityId);
  }

  /**
   * Fetches again the trust marks of a held valid or invalid peer that were fetched outside resolution, when half of
   * their lifetime has passed, so that they are renewed before they expire. A trust mark is asked for at the issuers
   * that the Trust Anchor lists for its type, as when it was requested. A trust mark that cannot be renewed is kept
   * until it expires.
   *
   * @param entityId the entity identifier
   * @return whether a trust mark was renewed
   * @throws PeerRegistryException if an issuer could not be asked; the trust marks that were renewed are kept
   */
  boolean renewFetchedTrustMarks(final @NonNull EntityID entityId) throws PeerRegistryException {
    final PeerRecord<D> peer = this.store.get(entityId);
    if (this.trustMarkCollector == null || peer == null || peer.getResolvedEntity() == null
        || peer.getState() != PeerState.VALID && peer.getState() != PeerState.INVALID) {
      return false;
    }
    final Instant now = this.clockSettings.now();
    final Map<String, TrustMarkJwt> renewed = new HashMap<>();
    FederationException failure = null;
    for (final HeldTrustMark held : peer.getTrustMarks()) {
      if (!held.isFetched() || held.isExpired(now) || !isHalfwayThrough(held.getTrustMark(), now)) {
        continue;
      }
      try {
        this.trustMarkCollector.fetch(peer.getResolvedEntity().getTrustChain(), this.entityTrust,
                held.getTrustMarkType(), null)
            .filter(t -> !t.serialize().equals(held.getTrustMark().serialize()))
            .ifPresent(t -> renewed.put(held.getTrustMark().serialize(), t));
      }
      catch (final FederationException e) {
        log.debug("The trust mark of type {} for {} could not be renewed: {}", held.getTrustMarkType(), entityId,
            e.getMessage());
        failure = e;
      }
    }
    if (!renewed.isEmpty()) {
      this.update(entityId, current -> {
        if (current == null || current.getState() != PeerState.VALID && current.getState() != PeerState.INVALID) {
          return current;
        }
        final List<HeldTrustMark> trustMarks = current.getTrustMarks().stream()
            .map(t -> {
              final TrustMarkJwt replacement = renewed.get(t.getTrustMark().serialize());
              return replacement != null ? new HeldTrustMark(replacement, true, null) : t;
            })
            .toList();
        return current.withTrustMarks(trustMarks, current.getMissingTrustMarkTypes());
      });
      log.debug("Renewed {} fetched trust marks of {}", renewed.size(), entityId);
    }
    if (failure != null) {
      throw new PeerRegistryException("A fetched trust mark of %s could not be renewed: %s"
          .formatted(entityId, failure.getMessage()), failure);
    }
    return !renewed.isEmpty();
  }

  /**
   * Tells whether half of the lifetime of a trust mark has passed. A trust mark without {@code exp} is never renewed.
   *
   * @param trustMark the trust mark
   * @param now the current time
   * @return whether half of its lifetime has passed
   */
  private static boolean isHalfwayThrough(final @NonNull TrustMarkJwt trustMark, final @NonNull Instant now) {
    final Instant expirationTime = trustMark.getExpirationTime();
    if (expirationTime == null) {
      return false;
    }
    final Duration lifetime = Duration.between(trustMark.getIssueTime(), expirationTime);
    return !now.isBefore(trustMark.getIssueTime().plus(lifetime.dividedBy(2)));
  }

  /**
   * Applies the plugins, the filter and the validator again to a held valid or invalid peer, without resolving it,
   * for example after the configuration of a plugin has changed. If the peer is resolved again meanwhile, the new
   * record is kept.
   *
   * @param entityId the entity identifier
   * @return whether the record was evaluated again
   */
  boolean reevaluate(final @NonNull EntityID entityId) {
    final PeerRecord<D> current = this.store.get(entityId);
    if (current == null || current.getResolvedEntity() == null || current.getResolvedAt() == null
        || current.getState() != PeerState.VALID && current.getState() != PeerState.INVALID) {
      return false;
    }
    final Instant now = this.clockSettings.now();
    final PeerRecord<D> candidate = this.evaluate(entityId, current.getResolvedEntity(), current, now,
        current.getResolvedAt(), current.getRetainedSince(), null);
    final PeerRecord<D> updated = this.update(entityId, latest ->
        latest != null && current.getResolvedAt().equals(latest.getResolvedAt())
            ? carryOver(candidate, latest, now)
            : latest);
    return updated != null && current.getResolvedAt().equals(updated.getResolvedAt());
  }

  /**
   * Runs the plugins on a resolved peer.
   *
   * @param entityId the entity identifier
   * @param resolved the resolved entity
   * @return the effective metadata and the assigned trust mark types
   */
  private @NonNull PeerChanges applyPlugins(final @NonNull EntityID entityId, final @NonNull ResolvedEntity resolved) {
    PeerChanges changes = new PeerChanges(resolved.getMetadata(), Set.of());
    for (final PeerPlugin plugin : this.plugins) {
      changes = Objects.requireNonNull(plugin.apply(entityId, resolved, changes), "A plugin returned null");
    }
    return changes;
  }

  /**
   * Makes the record of a resolved peer: applies the plugins, resolves the keys, and applies the filter and the
   * validator.
   *
   * @param entityId the entity identifier
   * @param resolved the resolved entity
   * @param previous the previous record, or {@code null}
   * @param now the current time
   * @param resolvedAt when the peer was resolved
   * @param retainedSince when the federation stopped knowing the peer, or {@code null}
   * @param givenKeys keys to use instead of resolving them, or {@code null}
   * @return the record
   */
  private @NonNull PeerRecord<D> evaluate(final @NonNull EntityID entityId, final @NonNull ResolvedEntity resolved,
      final @Nullable PeerRecord<D> previous, final @NonNull Instant now, final @NonNull Instant resolvedAt,
      final @Nullable Instant retainedSince, final @Nullable EntityJwks givenKeys) {
    final Instant expirationTime = resolved.getTrustChain().getSubjectConfiguration().getExpirationTime();
    final Instant removalTime =
        retainedSince != null ? expirationTime : expirationTime.plus(this.settings.getExpiryThreshold());
    if (resolved.getMetadata().getMetadata(this.entityType) == null) {
      return rejected(entityId, "Has no %s metadata".formatted(this.entityType.getValue()), now, expirationTime);
    }
    final PeerChanges changes = this.applyPlugins(entityId, resolved);
    final Map<String, Object> typeMetadata = changes.metadata().getMetadata(this.entityType);
    EntityJwks keys = null;
    String keyFailure = null;
    if (typeMetadata != null && JwksResolver.publishesKeys(typeMetadata)) {
      if (givenKeys != null) {
        keys = givenKeys;
      }
      else {
        try {
          keys = this.jwksResolver.resolve(entityId, typeMetadata,
              resolved.getTrustChain().getSubjectConfiguration().getJwks());
        }
        catch (final FederationException e) {
          final EntityJwks held = previous != null ? previous.getKeys() : null;
          if (PeerKeys.sameUrl(held, typeMetadata)) {
            log.warn("The keys of {} could not be obtained, the keys obtained at {} are kept: {}", entityId,
                Objects.requireNonNull(held).getObtained(), e.getMessage());
            keys = held;
          }
          else {
            log.info("The keys of {} could not be obtained: {}", entityId, e.getMessage());
            keyFailure = "The keys could not be obtained: " + e.getMessage();
          }
        }
      }
    }
    final ResolvedMetadata metadata =
        keys != null ? PeerKeys.withKeys(changes.metadata(), this.entityType, keys) : changes.metadata();
    final Map<String, Instant> statusTimes = new HashMap<>();
    if (previous != null) {
      previous.getTrustMarks().forEach(t -> {
        if (t.getStatusTime() != null) {
          statusTimes.put(t.getTrustMark().serialize(), t.getStatusTime());
        }
      });
    }
    final List<HeldTrustMark> trustMarks = resolved.getTrustMarks().stream()
        .map(t -> new HeldTrustMark(t, false, statusTimes.get(t.serialize())))
        .toList();
    final PeerRecord<D> candidate = carryOver(new PeerRecord<>(entityId, PeerState.VALID,
        PeerRecord.FEDERATION_SOURCE, metadata, keys, changes.trustMarkTypes(), resolved, trustMarks, Map.of(),
        resolvedAt, expirationTime, removalTime, null, null, retainedSince,
        previous != null ? previous.getData() : null), previous, now);
    final String rejection = this.filter.check(candidate.withoutExpiredTrustMarks(now));
    if (rejection != null) {
      log.debug("{} is rejected by the filter: {}", entityId, rejection);
      return rejected(entityId, rejection, now, expirationTime);
    }
    final PeerValidation<D> validation;
    if (keyFailure != null) {
      validation = PeerValidation.invalid(keyFailure, candidate.getData(), now.plus(this.settings.getRetryDelay()));
    }
    else {
      validation = this.validator != null
          ? Objects.requireNonNull(this.validator.validate(candidate, previous), "The validator returned null")
          : PeerValidation.valid(null);
    }
    final PeerRecord<D> result = new PeerRecord<>(entityId, validation.valid() ? PeerState.VALID : PeerState.INVALID,
        PeerRecord.FEDERATION_SOURCE, candidate.getMetadata(), keys, candidate.getAssignedTrustMarkTypes(), resolved,
        candidate.getTrustMarks(), candidate.getMissingTrustMarkTypes(), resolvedAt, expirationTime, removalTime,
        validation.reason(), validation.recheckTime(), retainedSince, validation.data());
    log.debug("Evaluated {}: {}", entityId, result);
    return result;
  }

  /**
   * Makes the record of a peer the federation does not know: a retained copy of a held peer, if such peers are kept
   * until they expire, or a not-found record.
   *
   * @param entityId the entity identifier
   * @param current the current record, or {@code null}
   * @param now the current time
   * @return the record
   */
  private @NonNull PeerRecord<D> notFound(final @NonNull EntityID entityId, final @Nullable PeerRecord<D> current,
      final @NonNull Instant now) {
    if (current != null && this.settings.isKeepUntilExpiry()
        && (current.getState() == PeerState.VALID || current.getState() == PeerState.INVALID)) {
      if (current.isRetained()) {
        return current;
      }
      return current.retained(now);
    }
    return new PeerRecord<>(entityId, PeerState.NOT_FOUND, PeerRecord.FEDERATION_SOURCE, null, null, Set.of(), null,
        List.of(), Map.of(), now, null, now.plus(this.settings.getNotFoundTime()), null, null, null, null);
  }

  /**
   * Makes a rejected record, kept until the peer's Entity Configuration expires.
   *
   * @param entityId the entity identifier
   * @param reason why the peer is rejected
   * @param now the current time
   * @param expirationTime the expiration time of the peer's Entity Configuration
   * @param <D> the type of the application's data
   * @return the record
   */
  private static <D> @NonNull PeerRecord<D> rejected(final @NonNull EntityID entityId, final @NonNull String reason,
      final @NonNull Instant now, final @NonNull Instant expirationTime) {
    return new PeerRecord<>(entityId, PeerState.REJECTED, PeerRecord.FEDERATION_SOURCE, null, null, Set.of(), null,
        List.of(), Map.of(), now, null, expirationTime, reason, null, null, null);
  }

  /**
   * Carries the trust marks that were fetched outside resolution over to a new record of a valid or invalid peer,
   * while they have not expired and the new resolution does not give the same type itself, and the trust mark types
   * that were found missing.
   *
   * @param peer the new record
   * @param previous the record before, or {@code null}
   * @param now the current time
   * @param <D> the type of the application's data
   * @return the record with the trust marks
   */
  private static <D> @NonNull PeerRecord<D> carryOver(final @NonNull PeerRecord<D> peer,
      final @Nullable PeerRecord<D> previous, final @NonNull Instant now) {
    if (previous == null || peer.getState() != PeerState.VALID && peer.getState() != PeerState.INVALID) {
      return peer;
    }
    final Set<String> resolvedTypes = peer.getTrustMarks().stream()
        .filter(t -> !t.isFetched())
        .map(HeldTrustMark::getTrustMarkType)
        .collect(java.util.stream.Collectors.toSet());
    final List<HeldTrustMark> trustMarks = new ArrayList<>(peer.getTrustMarks().stream()
        .filter(t -> !t.isFetched())
        .toList());
    previous.getTrustMarks().stream()
        .filter(t -> t.isFetched() && !t.isExpired(now) && !resolvedTypes.contains(t.getTrustMarkType()))
        .forEach(trustMarks::add);
    final Map<String, Instant> missing = new HashMap<>(previous.getMissingTrustMarkTypes());
    missing.putAll(peer.getMissingTrustMarkTypes());
    resolvedTypes.forEach(missing::remove);
    return peer.withTrustMarks(trustMarks, missing);
  }

  /**
   * Waits for a resolution made by another call.
   *
   * @param entityId the entity identifier
   * @param future the resolution
   * @param <D> the type of the application's data
   * @return the record
   * @throws PeerRegistryException if the resolution failed or the thread was interrupted
   */
  private static <D> @NonNull PeerRecord<D> await(final @NonNull EntityID entityId,
      final @NonNull CompletableFuture<PeerRecord<D>> future) throws PeerRegistryException {
    try {
      return future.get();
    }
    catch (final ExecutionException e) {
      if (e.getCause() instanceof final PeerRegistryException cause) {
        throw new PeerRegistryException(cause.getMessage(), cause);
      }
      if (e.getCause() instanceof final RuntimeException cause) {
        throw cause;
      }
      throw new IllegalStateException(e.getCause());
    }
    catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new PeerRegistryException("Interrupted while waiting for the resolution of " + entityId, e);
    }
  }

  /**
   * Builder for {@link FederationPeerSource}.
   *
   * @param <D> the type of the application's data
   */
  public static final class Builder<D> {

    /** The Entity Type. */
    private final EntityType entityType;

    /** The trusted entities. */
    private final EntityTrust entityTrust;

    /** The resolver. */
    private final PeerResolver resolver;

    /** The resolver of the keys. */
    private final JwksResolver jwksResolver;

    /** The store. */
    private final PeerStore<D> store;

    /** The Trust Anchors, or {@code null}. */
    private @Nullable List<EntityID> trustAnchors;

    /** The validator, or {@code null}. */
    private @Nullable PeerValidator<D> validator;

    /** The plugins. */
    private final List<PeerPlugin> plugins = new ArrayList<>();

    /** The trust mark collector, or {@code null}. */
    private @Nullable TrustMarkCollector trustMarkCollector;

    /** The settings, or {@code null}. */
    private @Nullable FederationPeerSettings settings;

    /** The listeners, or {@code null}. */
    private @Nullable FederationListeners listeners;

    /** The clock settings, or {@code null}. */
    private @Nullable ClockSettings clockSettings;

    /**
     * Constructor.
     *
     * @param entityType the Entity Type of the peers
     * @param entityTrust the trusted entities
     * @param resolver resolves the peers
     * @param jwksResolver resolves the keys of the peers
     * @param store keeps the records
     */
    private Builder(final @NonNull EntityType entityType, final @NonNull EntityTrust entityTrust,
        final @NonNull PeerResolver resolver, final @NonNull JwksResolver jwksResolver,
        final @NonNull PeerStore<D> store) {
      this.entityType = entityType;
      this.entityTrust = entityTrust;
      this.resolver = resolver;
      this.jwksResolver = jwksResolver;
      this.store = store;
    }

    /**
     * Sets the Trust Anchors to resolve against, in the order of preference. The default is the trusted entities of
     * the {@link EntityTrust} in their order.
     *
     * @param trustAnchors the Trust Anchors
     * @return this builder
     */
    public @NonNull Builder<D> trustAnchors(final @NonNull List<EntityID> trustAnchors) {
      this.trustAnchors = List.copyOf(trustAnchors);
      return this;
    }

    /**
     * Sets the application's check of a peer.
     *
     * @param validator the validator
     * @return this builder
     */
    public @NonNull Builder<D> validator(final @NonNull PeerValidator<D> validator) {
      this.validator = validator;
      return this;
    }

    /**
     * Adds a plugin, run after those added before.
     *
     * @param plugin the plugin
     * @return this builder
     */
    public @NonNull Builder<D> plugin(final @NonNull PeerPlugin plugin) {
      this.plugins.add(Objects.requireNonNull(plugin, "plugin must not be null"));
      return this;
    }

    /**
     * Sets the trust mark collector that fetches trust marks outside resolution.
     *
     * @param trustMarkCollector the trust mark collector
     * @return this builder
     */
    public @NonNull Builder<D> trustMarkCollector(final @NonNull TrustMarkCollector trustMarkCollector) {
      this.trustMarkCollector = trustMarkCollector;
      return this;
    }

    /**
     * Sets the settings.
     *
     * @param settings the settings
     * @return this builder
     */
    public @NonNull Builder<D> settings(final @NonNull FederationPeerSettings settings) {
      this.settings = settings;
      return this;
    }

    /**
     * Sets the listeners, of which the source calls the {@link PeerRegistryListener}s.
     *
     * @param listeners the listeners
     * @return this builder
     */
    public @NonNull Builder<D> listeners(final @NonNull FederationListeners listeners) {
      this.listeners = listeners;
      return this;
    }

    /**
     * Sets the clock settings.
     *
     * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
     * @return this builder
     */
    public @NonNull Builder<D> clockSettings(final @Nullable ClockSettings clockSettings) {
      this.clockSettings = clockSettings;
      return this;
    }

    /**
     * Builds the source.
     *
     * @return the source
     * @throws IllegalArgumentException if a Trust Anchor is not a trusted entity
     */
    public @NonNull FederationPeerSource<D> build() {
      return new FederationPeerSource<>(this.entityType, this.entityTrust, this.trustAnchors, this.resolver,
          this.jwksResolver, this.store, this.validator, this.plugins, this.trustMarkCollector, this.settings,
          this.listeners, this.clockSettings);
    }
  }

}
