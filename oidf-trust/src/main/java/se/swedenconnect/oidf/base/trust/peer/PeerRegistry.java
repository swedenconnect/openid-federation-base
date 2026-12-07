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

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.UnaryOperator;

/**
 * The registry of the peers an application deals with, for example the Relying Parties of an OpenID Provider. It
 * holds the peers of its sources ({@link PeerSource}), and gives each peer's metadata, trust mark types and the
 * application's own data, without resolving the peer on every request.
 * <p>
 * A registry holds the peers of one Entity Type: the federation source and the sources of configured peers must have
 * the same Entity Type. An application that deals with peers of several Entity Types uses one registry per type.
 * </p>
 * <p>
 * The sources are asked in their order, and the first source that knows a peer wins; a source knows a peer when it
 * gives a record that is not in the state {@link PeerState#NOT_FOUND}. The filter of the registry is applied to every
 * valid or invalid record when it is read, and a peer it rejects is given in the state {@link PeerState#REJECTED}. A
 * record read from the registry is current: it holds no trust marks that have expired.
 * </p>
 * <p>
 * Resolving a peer now, requesting a trust mark and changing the application's data are for federation peers, and
 * need a {@link FederationPeerSource} among the sources.
 * </p>
 * <p>
 * The keys of the peers' Entity Type are resolved by the federation source and the sources of configured peers, and
 * are in the effective metadata as its {@code jwks}. When a token names a key identifier that is not among the keys,
 * {@link #refreshKeys(EntityID, String)} gets them again. The federation peers' keys are renewed with the peers, and
 * {@link #renewStaticPeers()} renews those of the configured peers.
 * </p>
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public class PeerRegistry<D> {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(PeerRegistry.class);

  /** The sources, in order. */
  private final List<PeerSource<D>> sources;

  /** The filter. */
  private final PeerFilter filter;

  /** The federation source, or {@code null}. */
  private final @Nullable FederationPeerSource<D> federationSource;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param sources the sources, asked in this order
   * @param filter the filter, or {@code null} to accept every peer
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if there are no sources, two sources have the same name, there is more than
   *     one federation source, or the federation source and the sources of configured peers have different Entity
   *     Types
   */
  public PeerRegistry(final @NonNull List<PeerSource<D>> sources, final @Nullable PeerFilter filter,
      final @Nullable ClockSettings clockSettings) {
    this.sources = List.copyOf(Objects.requireNonNull(sources, "sources must not be null"));
    if (this.sources.isEmpty()) {
      throw new IllegalArgumentException("At least one source is needed");
    }
    final FederationPeerSource<D> federation = federationSource(this.sources);
    this.filter = filter != null ? filter : PeerFilter.acceptAll();
    this.federationSource = federation;
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    if (federation != null) {
      federation.setFilter(this.filter);
    }
  }

  /**
   * Gets the record of a peer. A federation peer that is not held is resolved, if the federation source is set to
   * do so, and an expired one is resolved again.
   *
   * @param entityId the entity identifier
   * @return the record, or {@code null} if no source knows the peer and none has a not-found record of it
   * @throws PeerRegistryException if a source failed before any source knew the peer
   */
  public @Nullable PeerRecord<D> get(final @NonNull EntityID entityId) throws PeerRegistryException {
    Objects.requireNonNull(entityId, "entityId must not be null");
    PeerRecord<D> notFound = null;
    for (final PeerSource<D> source : this.sources) {
      final PeerRecord<D> peer = source.get(entityId);
      if (peer == null) {
        continue;
      }
      if (peer.getState() == PeerState.NOT_FOUND) {
        log.trace("The source {} has a not-found record of {}", source.getName(), entityId);
        if (notFound == null) {
          notFound = peer;
        }
        continue;
      }
      final PeerRecord<D> filtered = this.filtered(peer, this.clockSettings.now());
      log.debug("Got {} from the source {}: {}", entityId, source.getName(), filtered.getState());
      return filtered;
    }
    log.debug("No source knows {}{}", entityId, notFound != null ? ", a not-found record is given" : "");
    return notFound;
  }

  /**
   * Gets the record of a peer that may be used: one in the state {@link PeerState#VALID}.
   *
   * @param entityId the entity identifier
   * @return the record, or {@code null} if the peer is not valid or not known
   * @throws PeerRegistryException if a source failed before any source knew the peer
   */
  public @Nullable PeerRecord<D> getValid(final @NonNull EntityID entityId) throws PeerRegistryException {
    final PeerRecord<D> peer = this.get(entityId);
    return peer != null && peer.getState() == PeerState.VALID ? peer : null;
  }

  /**
   * Gets the records of all peers the sources hold now, with the precedence of {@link #get(EntityID)} and the filter
   * applied, without resolving peers. The keys of configured peers that have not been read before are fetched.
   *
   * @return the records
   */
  public @NonNull List<PeerRecord<D>> getAll() {
    final Instant now = this.clockSettings.now();
    final Set<EntityID> seen = new HashSet<>();
    final List<PeerRecord<D>> peers = new ArrayList<>();
    for (final PeerSource<D> source : this.sources) {
      for (final PeerRecord<D> peer : source.getAll()) {
        if (peer.getState() != PeerState.NOT_FOUND && seen.add(peer.getEntityId())) {
          peers.add(this.filtered(peer, now));
        }
      }
    }
    return peers;
  }

  /**
   * Resolves a federation peer now and stores the result, for example after an application has learned that the
   * peer's data changed. The registry's precedence is not applied: the federation source's record is returned.
   *
   * @param entityId the entity identifier
   * @param knownPath a path from a Trust Anchor down to the peer's immediate superior, to try first, or {@code null}
   * @return the record of the federation source, with the filter applied
   * @throws PeerRegistryException if it could not be found out whether the federation knows the peer
   * @throws IllegalStateException if there is no federation source
   */
  public @NonNull PeerRecord<D> resolve(final @NonNull EntityID entityId, final @Nullable List<EntityID> knownPath)
      throws PeerRegistryException {
    return this.filtered(this.federation().resolve(entityId, knownPath), this.clockSettings.now());
  }

  /**
   * Fetches a trust mark for a federation peer from its issuer, see
   * {@link FederationPeerSource#requestTrustMark(EntityID, String)}.
   *
   * @param entityId the entity identifier
   * @param type the trust mark type
   * @return the record of the federation source, with the filter applied, or {@code null} if it does not hold the peer
   * @throws PeerRegistryException if the peer could not be resolved, or the issuer could not be asked
   * @throws IllegalStateException if there is no federation source, or it has no trust mark collector
   */
  public @Nullable PeerRecord<D> requestTrustMark(final @NonNull EntityID entityId, final @NonNull String type)
      throws PeerRegistryException {
    final PeerRecord<D> peer = this.federation().requestTrustMark(entityId, type);
    return peer != null ? this.filtered(peer, this.clockSettings.now()) : null;
  }

  /**
   * Gets the keys of a peer again, after a token arrived with a key identifier that is not among them, see
   * {@link FederationPeerSource#refreshKeys(EntityID, String)} and {@link StaticPeerSource#refreshKeys(EntityID,
   * String)}. Keys are not fetched sooner than a minimum time after they were obtained.
   *
   * @param entityId the entity identifier
   * @param kid the key identifier that was not found
   * @return the record, with the filter applied, or {@code null} if no source knows the peer and none has a not-found
   *     record of it
   * @throws PeerRegistryException if a source failed before any source knew the peer
   */
  public @Nullable PeerRecord<D> refreshKeys(final @NonNull EntityID entityId, final @NonNull String kid)
      throws PeerRegistryException {
    Objects.requireNonNull(kid, "kid must not be null");
    final PeerRecord<D> peer = this.get(entityId);
    if (peer == null || peer.getState() != PeerState.VALID && peer.getState() != PeerState.INVALID
        || peer.getKeys() == null || peer.getKeys().hasKey(kid)) {
      return peer;
    }
    PeerRecord<D> refreshed = null;
    for (final PeerSource<D> source : this.sources) {
      if (!source.getName().equals(peer.getSource())) {
        continue;
      }
      if (source instanceof final FederationPeerSource<D> federation) {
        refreshed = federation.refreshKeys(entityId, kid);
      }
      else if (source instanceof final StaticPeerSource<D> configured) {
        refreshed = configured.refreshKeys(entityId, kid);
      }
    }
    return refreshed != null ? this.filtered(refreshed, this.clockSettings.now()) : peer;
  }

  /**
   * Renews the configured peers: their metadata given by a URL and their keys, see {@link StaticPeerSource#renew()}.
   * The application schedules it, for example next to the renewal of the federation peers.
   *
   * @return the result of all sources of configured peers together
   */
  public @NonNull PeerJobResult renewStaticPeers() {
    int processed = 0;
    int changed = 0;
    int failed = 0;
    for (final PeerSource<D> source : this.sources) {
      if (source instanceof final StaticPeerSource<D> configured) {
        final PeerJobResult result = configured.renew();
        processed += result.getProcessed();
        changed += result.getChanged();
        failed += result.getFailed();
      }
    }
    return new PeerJobResult(StaticPeerSource.RENEWAL, true, true, processed, changed, 0, failed);
  }

  /**
   * Changes the application's data of a federation peer atomically.
   *
   * @param entityId the entity identifier
   * @param change gives the new data from the current data
   * @return the new record of the federation source, or {@code null} if it does not hold the peer
   * @throws IllegalStateException if there is no federation source
   */
  public @Nullable PeerRecord<D> updateData(final @NonNull EntityID entityId,
      final @NonNull UnaryOperator<@Nullable D> change) {
    final PeerRecord<D> peer = this.federation().updateData(entityId, change);
    return peer != null ? peer.withoutExpiredTrustMarks(this.clockSettings.now()) : null;
  }

  /**
   * Gets the federation source.
   *
   * @return the federation source, or {@code null} if there is none
   */
  public @Nullable FederationPeerSource<D> getFederationSource() {
    return this.federationSource;
  }

  /**
   * Checks the sources and finds the federation source.
   *
   * @param sources the sources
   * @param <D> the type of the application's data
   * @return the federation source, or {@code null} if there is none
   * @throws IllegalArgumentException if two sources have the same name, there is more than one federation source, or
   *     the sources have different Entity Types
   */
  private static <D> @Nullable FederationPeerSource<D> federationSource(final @NonNull List<PeerSource<D>> sources) {
    final Set<String> names = new HashSet<>();
    FederationPeerSource<D> federation = null;
    EntityType entityType = null;
    for (final PeerSource<D> source : sources) {
      if (!names.add(source.getName())) {
        throw new IllegalArgumentException("Two sources are named '%s'".formatted(source.getName()));
      }
      final EntityType sourceType;
      if (source instanceof final FederationPeerSource<D> f) {
        if (federation != null) {
          throw new IllegalArgumentException("There can only be one federation source");
        }
        federation = f;
        sourceType = f.getEntityType();
      }
      else if (source instanceof final StaticPeerSource<D> s) {
        sourceType = s.getEntityType();
      }
      else {
        continue;
      }
      if (entityType != null && !entityType.equals(sourceType)) {
        throw new IllegalArgumentException("The source '%s' has the Entity Type %s, but the registry has %s"
            .formatted(source.getName(), sourceType.getValue(), entityType.getValue()));
      }
      entityType = sourceType;
    }
    return federation;
  }

  /**
   * Makes a record current: removes the trust marks that have expired, and applies the filter to a valid or invalid
   * record.
   *
   * @param peer the record
   * @param now the current time
   * @return the current record, or a rejected copy
   */
  private @NonNull PeerRecord<D> filtered(final @NonNull PeerRecord<D> peer, final @NonNull Instant now) {
    final PeerRecord<D> current = peer.withoutExpiredTrustMarks(now);
    if (current.getState() != PeerState.VALID && current.getState() != PeerState.INVALID) {
      return current;
    }
    final String rejection = this.filter.check(current);
    if (rejection != null) {
      log.debug("The filter of the registry rejects {}: {}", current.getEntityId(), rejection);
      return current.rejected(rejection);
    }
    return current;
  }

  /**
   * Gets the federation source.
   *
   * @return the federation source
   * @throws IllegalStateException if there is none
   */
  private @NonNull FederationPeerSource<D> federation() {
    if (this.federationSource == null) {
      throw new IllegalStateException("The registry has no federation source");
    }
    return this.federationSource;
  }

}
