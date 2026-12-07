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

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.keys.EntityJwks;
import se.swedenconnect.oidf.base.keys.JwksRepresentation;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A {@link PeerSource} of configured peers, for example peers that are not part of the federation, or that the
 * application wants to give fixed metadata. The peers are given as records made with
 * {@link PeerRecord#valid(EntityID, String, ResolvedMetadata, java.util.Set, Object)}.
 * <p>
 * Nothing is done when the source is created. When a peer is read for the first time, the keys of its Entity Type are
 * resolved with a {@link JwksResolver}, as for a federation peer, and the peer is checked by the validator, if one is
 * given. In the metadata of that Entity Type, the {@code jwks} is set to the keys, and the {@code jwks_uri} is
 * removed. A configured peer has no Federation Entity Keys, so a {@code signed_jwks_uri} cannot be verified: it is
 * left out when the metadata also has a {@code jwks} or a {@code jwks_uri}, and otherwise the peer is invalid. If the keys cannot be
 * obtained, the peer is invalid, and the next read tries again.
 * </p>
 * <p>
 * After the first read, the keys are fetched again only by {@link #refreshKeys(EntityID, String)}, when a token names
 * a key identifier that is not among the keys, and by {@link #renewKeys()}, which the application may schedule.
 * </p>
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public class StaticPeerSource<D> implements PeerSource<D> {

  /** The name of the job result of {@link #renewKeys()}. */
  public static final String KEY_RENEWAL = "static-peer-keys";

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(StaticPeerSource.class);

  /** The name of the source. */
  private final String name;

  /** The Entity Type whose keys are resolved. */
  private final EntityType entityType;

  /** Resolves the keys of the peers. */
  private final JwksResolver jwksResolver;

  /** The validator, or {@code null}. */
  private final @Nullable PeerValidator<D> validator;

  /** The peers. */
  private final Map<EntityID, Entry<D>> peers;

  /**
   * Constructor.
   *
   * @param name the name of the source, which the records must carry as their source
   * @param entityType the Entity Type whose keys are resolved
   * @param peers the peers
   * @param jwksResolver resolves the keys of the peers
   * @param validator the application's check of a peer, or {@code null} to keep the records as given
   * @throws IllegalArgumentException if a record has another source name, is not valid or invalid, or a peer is
   *     given twice
   */
  public StaticPeerSource(final @NonNull String name, final @NonNull EntityType entityType,
      final @NonNull Collection<PeerRecord<D>> peers, final @NonNull JwksResolver jwksResolver,
      final @Nullable PeerValidator<D> validator) {
    this.name = Objects.requireNonNull(name, "name must not be null");
    this.entityType = Objects.requireNonNull(entityType, "entityType must not be null");
    this.jwksResolver = Objects.requireNonNull(jwksResolver, "jwksResolver must not be null");
    this.validator = validator;
    final Map<EntityID, Entry<D>> map = new LinkedHashMap<>();
    for (final PeerRecord<D> peer : Objects.requireNonNull(peers, "peers must not be null")) {
      if (!name.equals(peer.getSource())) {
        throw new IllegalArgumentException("The record of %s has the source '%s', not '%s'"
            .formatted(peer.getEntityId(), peer.getSource(), name));
      }
      if (peer.getState() != PeerState.VALID && peer.getState() != PeerState.INVALID) {
        throw new IllegalArgumentException("The record of %s must be valid or invalid".formatted(peer.getEntityId()));
      }
      if (map.put(peer.getEntityId(), new Entry<>(peer)) != null) {
        throw new IllegalArgumentException("%s is given twice".formatted(peer.getEntityId()));
      }
    }
    this.peers = map;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return this.name;
  }

  /**
   * Gets the Entity Type whose keys are resolved.
   *
   * @return the Entity Type
   */
  public @NonNull EntityType getEntityType() {
    return this.entityType;
  }

  /**
   * Gets the record of a peer. The first read of a peer resolves its keys and runs the validator.
   */
  @Override
  public @Nullable PeerRecord<D> get(final @NonNull EntityID entityId) {
    final Entry<D> entry = this.peers.get(Objects.requireNonNull(entityId, "entityId must not be null"));
    return entry != null ? this.current(entry) : null;
  }

  /**
   * Gets the records of all peers. The keys of a peer that has not been read before are resolved.
   */
  @Override
  public @NonNull Collection<PeerRecord<D>> getAll() {
    final List<PeerRecord<D>> records = new ArrayList<>();
    this.peers.values().forEach(entry -> records.add(this.current(entry)));
    return records;
  }

  /**
   * Gets the keys of a peer again, after a token arrived with a key identifier that is not among them. The keys are
   * fetched again with {@link JwksResolver#refresh(EntityJwks, EntityID, Map, JWKSet)}, which does not fetch sooner
   * than a minimum time after they were obtained. With new keys, the validator runs again.
   *
   * @param entityId the entity identifier
   * @param kid the key identifier that was not found
   * @return the record, unchanged if the keys already hold the key identifier, the peer has no keys, or the keys were
   *     not fetched again; or {@code null} if the source does not have the peer
   */
  public @Nullable PeerRecord<D> refreshKeys(final @NonNull EntityID entityId, final @NonNull String kid) {
    Objects.requireNonNull(kid, "kid must not be null");
    final Entry<D> entry = this.peers.get(Objects.requireNonNull(entityId, "entityId must not be null"));
    if (entry == null) {
      return null;
    }
    synchronized (entry.lock) {
      final PeerRecord<D> current = this.current(entry);
      final EntityJwks held = current.getKeys();
      final Map<String, Object> metadata = this.keyMetadata(entry.configured);
      if (held == null || held.hasKey(kid) || metadata == null) {
        return current;
      }
      final EntityJwks keys = this.jwksResolver.refresh(held, entityId, metadata, new JWKSet());
      if (keys != held) {
        log.debug("Got the keys of {} again, since the key identifier {} was not among them", entityId, kid);
        entry.current = this.evaluate(entry, current, keys);
      }
      return entry.current;
    }
  }

  /**
   * Resolves the keys of the peers that have been read again, through the cache of the federation client, and runs
   * the validator again. Keys that cannot be obtained are kept. Peers that have not been read yet are left until
   * they are read.
   *
   * @return the result: the peers processed, those whose keys changed, and those whose keys could not be obtained,
   *     whether the keys held before were kept or not
   */
  public @NonNull PeerJobResult renewKeys() {
    int processed = 0;
    int changed = 0;
    int failed = 0;
    for (final Entry<D> entry : this.peers.values()) {
      synchronized (entry.lock) {
        final PeerRecord<D> current = entry.current;
        if (current == null || current.getKeys() == null && !entry.keysPending) {
          continue;
        }
        processed++;
        entry.current = this.evaluate(entry, current, null);
        if (entry.keysPending || current.getKeys() != null && entry.current.getKeys() == current.getKeys()) {
          failed++;
        }
        else if (!sameKeys(current.getKeys(), entry.current.getKeys())) {
          changed++;
        }
      }
    }
    return new PeerJobResult(KEY_RENEWAL, true, true, processed, changed, 0, failed);
  }

  /**
   * Gives the current record of a peer, evaluating it at the first read and while its keys could not be obtained.
   *
   * @param entry the entry of the peer
   * @return the record
   */
  private @NonNull PeerRecord<D> current(final @NonNull Entry<D> entry) {
    synchronized (entry.lock) {
      if (entry.current == null || entry.keysPending) {
        entry.current = this.evaluate(entry, entry.current, null);
      }
      return entry.current;
    }
  }

  /**
   * Makes the record of a peer: resolves its keys and runs the validator.
   *
   * @param entry the entry of the peer
   * @param previous the record before, or {@code null}
   * @param givenKeys keys to use instead of resolving them, or {@code null}
   * @return the record
   */
  private @NonNull PeerRecord<D> evaluate(final @NonNull Entry<D> entry, final @Nullable PeerRecord<D> previous,
      final @Nullable EntityJwks givenKeys) {
    final PeerRecord<D> configured = entry.configured;
    final EntityID entityId = configured.getEntityId();
    final ResolvedMetadata configuredMetadata = Objects.requireNonNull(configured.getMetadata());
    final D data = previous != null ? previous.getData() : configured.getData();
    entry.keysPending = false;
    final Map<String, Object> typeMetadata = configuredMetadata.getMetadata(this.entityType);
    EntityJwks keys = null;
    String keyFailure = null;
    if (typeMetadata != null && JwksResolver.publishesKeys(typeMetadata)) {
      final Map<String, Object> keySource = this.keyMetadata(configured);
      if (previous == null && keySource != null && keySource.size() < typeMetadata.size()) {
        log.info("The signed_jwks_uri of the configured peer {} cannot be verified, its jwks or jwks_uri is used",
            entityId);
      }
      if (keySource == null) {
        keyFailure = "The signed_jwks_uri cannot be verified, since a configured peer has no Federation Entity Keys";
      }
      else if (givenKeys != null) {
        keys = givenKeys;
      }
      else {
        try {
          keys = this.jwksResolver.resolve(entityId, keySource, new JWKSet());
        }
        catch (final FederationException e) {
          final EntityJwks held = previous != null ? previous.getKeys() : null;
          if (PeerKeys.sameUrl(held, keySource)) {
            log.warn("The keys of {} could not be obtained, the keys obtained at {} are kept: {}", entityId,
                Objects.requireNonNull(held).getObtained(), e.getMessage());
            keys = held;
          }
          else {
            log.info("The keys of {} could not be obtained: {}", entityId, e.getMessage());
            keyFailure = "The keys could not be obtained: " + e.getMessage();
            entry.keysPending = true;
          }
        }
      }
    }
    final ResolvedMetadata metadata =
        keys != null ? PeerKeys.withKeys(configuredMetadata, this.entityType, keys) : configuredMetadata;
    if (keyFailure != null) {
      return this.record(configured, PeerState.INVALID, metadata, null, keyFailure, data);
    }
    final PeerRecord<D> candidate =
        this.record(configured, configured.getState(), metadata, keys, configured.getReason(), data);
    if (this.validator == null) {
      return candidate;
    }
    final PeerValidation<D> result =
        Objects.requireNonNull(this.validator.validate(candidate, previous), "The validator returned null");
    return result.valid()
        ? this.record(configured, PeerState.VALID, metadata, keys, null, result.data())
        : this.record(configured, PeerState.INVALID, metadata, keys, Objects.requireNonNull(result.reason()),
            result.data());
  }

  /**
   * Gives the metadata of the Entity Type of a configured peer that its keys are resolved from: without a
   * {@code signed_jwks_uri}, which cannot be verified.
   *
   * @param configured the configured record
   * @return the metadata, or {@code null} if it has a {@code signed_jwks_uri} but neither {@code jwks} nor
   *     {@code jwks_uri}, or no metadata of the Entity Type
   */
  private @Nullable Map<String, Object> keyMetadata(final @NonNull PeerRecord<D> configured) {
    final Map<String, Object> metadata = Objects.requireNonNull(configured.getMetadata()).getMetadata(this.entityType);
    if (metadata == null) {
      return null;
    }
    if (metadata.get(JwksRepresentation.SIGNED_JWKS_URI.getParameterName()) == null) {
      return metadata;
    }
    if (metadata.get(JwksRepresentation.JWKS.getParameterName()) == null
        && metadata.get(JwksRepresentation.JWKS_URI.getParameterName()) == null) {
      return null;
    }
    return PeerKeys.withoutSignedJwksUri(metadata);
  }

  /**
   * Makes a record of a configured peer.
   *
   * @param configured the configured record
   * @param state the state
   * @param metadata the metadata
   * @param keys the keys, or {@code null}
   * @param reason why the peer is invalid, or {@code null}
   * @param data the application's data, or {@code null}
   * @return the record
   */
  private @NonNull PeerRecord<D> record(final @NonNull PeerRecord<D> configured, final @NonNull PeerState state,
      final @NonNull ResolvedMetadata metadata, final @Nullable EntityJwks keys, final @Nullable String reason,
      final @Nullable D data) {
    return new PeerRecord<>(configured.getEntityId(), state, this.name, metadata, keys,
        configured.getAssignedTrustMarkTypes(), null, List.of(), Map.of(), null, null, null, reason, null, null, data);
  }

  /**
   * Tells whether two sets of keys hold the same keys.
   *
   * @param a the first, or {@code null}
   * @param b the second, or {@code null}
   * @return whether they hold the same keys
   */
  private static boolean sameKeys(final @Nullable EntityJwks a, final @Nullable EntityJwks b) {
    return a == null || b == null
        ? a == b
        : a.getKeys().toJSONObject(true).equals(b.getKeys().toJSONObject(true));
  }

  /**
   * A configured peer and its current record.
   *
   * @param <D> the type of the application's data
   */
  private static final class Entry<D> {

    /** The lock that the reads and updates of the entry take. */
    private final Object lock = new Object();

    /** The record as configured. */
    private final PeerRecord<D> configured;

    /** The current record, or {@code null} before the first read. */
    private @Nullable PeerRecord<D> current;

    /** Whether the keys could not be obtained, so that the next read tries again. */
    private boolean keysPending;

    /**
     * Constructor.
     *
     * @param configured the record as configured
     */
    private Entry(final @NonNull PeerRecord<D> configured) {
      this.configured = configured;
    }
  }

}
