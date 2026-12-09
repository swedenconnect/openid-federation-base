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
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.client.MetadataFetcher;
import se.swedenconnect.oidf.base.keys.EntityJwks;
import se.swedenconnect.oidf.base.keys.JwksRepresentation;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * A {@link PeerSource} of configured peers, for example peers that are not part of the federation, or that the
 * application wants to give fixed metadata. A peer is given either as a record made with
 * {@link PeerRecord#valid(EntityID, String, ResolvedMetadata, Set, PeerData)}, or by a URL where its metadata is
 * published as a JSON document, for example the discovery document of an OpenID Provider.
 * <p>
 * Nothing is done when the source is created. When a peer is read for the first time, the metadata of a peer given by
 * a URL is fetched with a {@link MetadataFetcher}, and its {@code issuer} must be the peer's entity identifier. Then
 * the keys of its Entity Type are resolved with a {@link JwksResolver}, as for a federation peer, and the peer is
 * checked by the validator, if one is given. In the metadata of that Entity Type, the {@code jwks} is set to the keys,
 * and the {@code jwks_uri} is removed. A configured peer has no Federation Entity Keys, so a {@code signed_jwks_uri}
 * cannot be verified: it is left out when the metadata also has a {@code jwks} or a {@code jwks_uri}, and otherwise
 * the peer is invalid. If the metadata or the keys cannot be obtained, the peer is invalid, and the next read tries
 * again.
 * </p>
 * <p>
 * After the first read, the keys are fetched again only by {@link #refreshKeys(EntityID, String)}, when a token names
 * a key identifier that is not among the keys, and by {@link #renew()}, which the application may schedule and which
 * also fetches the metadata given by a URL again.
 * </p>
 *
 * @author Martin Lindström
 */
public class StaticPeerSource implements PeerSource {

  /** The name of the job result of {@link #renew()}. */
  public static final String RENEWAL = "static-peers";

  /** The metadata parameter that must be the peer's entity identifier in metadata given by a URL. */
  private static final String ISSUER = "issuer";

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(StaticPeerSource.class);

  /** The name of the source. */
  private final String name;

  /** The Entity Type whose keys are resolved. */
  private final EntityType entityType;

  /** Resolves the keys of the peers. */
  private final JwksResolver jwksResolver;

  /** Fetches the metadata of the peers given by a URL, or {@code null} if there are none. */
  private final @Nullable MetadataFetcher metadataFetcher;

  /** The validator, or {@code null}. */
  private final @Nullable PeerValidator validator;

  /** The peers. */
  private final Map<EntityID, Entry> peers;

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
      final @NonNull Collection<PeerRecord> peers, final @NonNull JwksResolver jwksResolver,
      final @Nullable PeerValidator validator) {
    this(name, entityType, peers, Map.of(), jwksResolver, null, validator);
  }

  /**
   * Constructor for a source that also has peers whose metadata is fetched from a URL.
   *
   * @param name the name of the source, which the records must carry as their source
   * @param entityType the Entity Type whose keys are resolved, and whose metadata is fetched from the URLs
   * @param peers the peers given as records
   * @param metadataUris the peers given by the URL of their metadata, by entity identifier
   * @param jwksResolver resolves the keys of the peers
   * @param metadataFetcher fetches the metadata from the URLs, or {@code null} if no peer is given by a URL
   * @param validator the application's check of a peer, or {@code null} to keep the records as given
   * @throws IllegalArgumentException if a record has another source name, is not valid or invalid, a peer is given
   *     twice, an entity identifier is not valid, or peers are given by a URL without a metadata fetcher
   */
  public StaticPeerSource(final @NonNull String name, final @NonNull EntityType entityType,
      final @NonNull Collection<PeerRecord> peers, final @NonNull Map<EntityID, URI> metadataUris,
      final @NonNull JwksResolver jwksResolver, final @Nullable MetadataFetcher metadataFetcher,
      final @Nullable PeerValidator validator) {
    this.name = Objects.requireNonNull(name, "name must not be null");
    this.entityType = Objects.requireNonNull(entityType, "entityType must not be null");
    this.jwksResolver = Objects.requireNonNull(jwksResolver, "jwksResolver must not be null");
    this.metadataFetcher = metadataFetcher;
    this.validator = validator;
    if (!Objects.requireNonNull(metadataUris, "metadataUris must not be null").isEmpty() && metadataFetcher == null) {
      throw new IllegalArgumentException("A metadata fetcher is required for peers given by a URL");
    }
    final Map<EntityID, Entry> map = new LinkedHashMap<>();
    for (final PeerRecord peer : Objects.requireNonNull(peers, "peers must not be null")) {
      if (!name.equals(peer.getSource())) {
        throw new IllegalArgumentException("The record of %s has the source '%s', not '%s'"
            .formatted(peer.getEntityId(), peer.getSource(), name));
      }
      if (peer.getState() != PeerState.VALID && peer.getState() != PeerState.INVALID) {
        throw new IllegalArgumentException("The record of %s must be valid or invalid".formatted(peer.getEntityId()));
      }
      if (map.put(peer.getEntityId(), new Entry(peer, null)) != null) {
        throw new IllegalArgumentException("%s is given twice".formatted(peer.getEntityId()));
      }
    }
    metadataUris.forEach((entityId, uri) -> {
      Objects.requireNonNull(uri, "The URL of %s must not be null".formatted(entityId));
      try {
        EntityIdentifierUtils.validate(entityId);
      }
      catch (final FederationException e) {
        throw new IllegalArgumentException(e.getMessage(), e);
      }
      final PeerRecord unread =
          PeerRecord.valid(entityId, name, ResolvedMetadata.of(Map.of()), Set.of(), null);
      if (map.put(entityId, new Entry(unread, uri)) != null) {
        throw new IllegalArgumentException("%s is given twice".formatted(entityId));
      }
    });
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
  public @Nullable PeerRecord get(final @NonNull EntityID entityId) {
    final Entry entry = this.peers.get(Objects.requireNonNull(entityId, "entityId must not be null"));
    return entry != null ? this.current(entry) : null;
  }

  /**
   * Gets the records of all peers. The keys of a peer that has not been read before are resolved.
   */
  @Override
  public @NonNull Collection<PeerRecord> getAll() {
    final List<PeerRecord> records = new ArrayList<>();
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
  public @Nullable PeerRecord refreshKeys(final @NonNull EntityID entityId, final @NonNull String kid) {
    Objects.requireNonNull(kid, "kid must not be null");
    final Entry entry = this.peers.get(Objects.requireNonNull(entityId, "entityId must not be null"));
    if (entry == null) {
      return null;
    }
    synchronized (entry.lock) {
      final PeerRecord current = this.current(entry);
      final EntityJwks held = current.getKeys();
      final Map<String, Object> metadata = this.keyMetadata(entry.configured);
      if (held == null || held.hasKey(kid) || metadata == null) {
        return current;
      }
      final EntityJwks keys = this.jwksResolver.refresh(held, entityId, metadata, new JWKSet());
      if (keys != held) {
        log.debug("Got the keys of {} again, since the key identifier {} was not among them", entityId, kid);
        entry.current = this.evaluate(entry, current, keys, false);
      }
      return entry.current;
    }
  }

  /**
   * Fetches the metadata of the peers given by a URL again, resolves the keys again, both through the cache of the
   * federation client, and runs the validator again. Metadata and keys that cannot be obtained are kept. Peers that
   * have not been read yet are left until they are read, and so are peers whose metadata publishes no keys and is not
   * given by a URL.
   *
   * @return the result: the peers processed, those whose metadata or keys changed, and those whose metadata or keys
   *     could not be obtained, whether what was held before was kept or not
   */
  public @NonNull PeerJobResult renew() {
    int processed = 0;
    int changed = 0;
    int failed = 0;
    for (final Entry entry : this.peers.values()) {
      synchronized (entry.lock) {
        final PeerRecord current = entry.current;
        if (current == null || current.getKeys() == null && !entry.pending && entry.metadataUri == null) {
          continue;
        }
        processed++;
        final ResolvedMetadata configuredBefore = entry.configured.getMetadata();
        entry.current = this.evaluate(entry, current, null, true);
        if (entry.failed) {
          failed++;
        }
        else if (!sameKeys(current.getKeys(), entry.current.getKeys())
            || metadataChanged(configuredBefore, entry.configured.getMetadata())) {
          changed++;
        }
      }
    }
    return new PeerJobResult(RENEWAL, true, true, processed, changed, 0, failed);
  }

  /**
   * Gives the current record of a peer, evaluating it at the first read and while its keys could not be obtained.
   *
   * @param entry the entry of the peer
   * @return the record
   */
  private @NonNull PeerRecord current(final @NonNull Entry entry) {
    synchronized (entry.lock) {
      if (entry.current == null || entry.pending) {
        entry.current = this.evaluate(entry, entry.current, null, true);
      }
      return entry.current;
    }
  }

  /**
   * Makes the record of a peer: fetches its metadata if it is given by a URL, resolves its keys and runs the
   * validator.
   *
   * @param entry the entry of the peer
   * @param previous the record before, or {@code null}
   * @param givenKeys keys to use instead of resolving them, or {@code null}
   * @param fetchMetadata whether the metadata of a peer given by a URL is fetched
   * @return the record
   */
  private @NonNull PeerRecord evaluate(final @NonNull Entry entry, final @Nullable PeerRecord previous,
      final @Nullable EntityJwks givenKeys, final boolean fetchMetadata) {
    entry.pending = false;
    entry.failed = false;
    final PeerData data = previous != null ? previous.getData() : entry.configured.getData();
    if (entry.metadataUri != null && fetchMetadata) {
      final Failure metadataFailure = this.fetchMetadata(entry);
      if (metadataFailure != null) {
        return this.record(entry.configured, PeerState.INVALID, Objects.requireNonNull(entry.configured.getMetadata()),
            null, metadataFailure.reason(), metadataFailure.errorCode(), data);
      }
    }
    final PeerRecord configured = entry.configured;
    final EntityID entityId = configured.getEntityId();
    final ResolvedMetadata configuredMetadata = Objects.requireNonNull(configured.getMetadata());
    final Map<String, Object> typeMetadata = configuredMetadata.getMetadata(this.entityType);
    EntityJwks keys = null;
    Failure keyFailure = null;
    if (typeMetadata != null && JwksResolver.publishesKeys(typeMetadata)) {
      final Map<String, Object> keySource = this.keyMetadata(configured);
      if (previous == null && keySource != null && keySource.size() < typeMetadata.size()) {
        log.info("The signed_jwks_uri of the configured peer {} cannot be verified, its jwks or jwks_uri is used",
            entityId);
      }
      if (keySource == null) {
        keyFailure = new Failure(
            "The signed_jwks_uri cannot be verified, since a configured peer has no Federation Entity Keys",
            ErrorCodes.INVALID_JWKS);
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
          entry.failed = true;
          if (PeerKeys.sameUrl(held, keySource)) {
            log.warn("The keys of {} could not be obtained, the keys obtained at {} are kept: {}", entityId,
                Objects.requireNonNull(held).getObtained(), e.getMessage());
            keys = held;
          }
          else {
            log.info("The keys of {} could not be obtained: {}", entityId, e.getMessage());
            keyFailure = new Failure("The keys could not be obtained: " + e.getMessage(), e.getErrorCode());
            entry.pending = true;
          }
        }
      }
    }
    final ResolvedMetadata metadata =
        keys != null ? PeerKeys.withKeys(configuredMetadata, this.entityType, keys) : configuredMetadata;
    if (keyFailure != null) {
      return this.record(configured, PeerState.INVALID, metadata, null, keyFailure.reason(), keyFailure.errorCode(),
          data);
    }
    final PeerRecord candidate =
        this.record(configured, configured.getState(), metadata, keys, configured.getReason(),
            configured.getErrorCode(), data);
    if (this.validator == null) {
      return candidate;
    }
    final PeerValidation result =
        Objects.requireNonNull(this.validator.validate(candidate, previous), "The validator returned null");
    return result.valid()
        ? this.record(configured, PeerState.VALID, metadata, keys, null, null, result.data())
        : this.record(configured, PeerState.INVALID, metadata, keys, Objects.requireNonNull(result.reason()), null,
            result.data());
  }

  /**
   * Fetches the metadata of a peer given by a URL, and checks its {@code issuer}. On success, the configured record of
   * the entry is replaced by one with the fetched metadata as the metadata of the source's Entity Type. When the
   * metadata cannot be obtained and metadata was fetched before, that is kept.
   *
   * @param entry the entry of the peer
   * @return why the peer is invalid, or {@code null} if the entry has metadata
   */
  private @Nullable Failure fetchMetadata(final @NonNull Entry entry) {
    final EntityID entityId = entry.configured.getEntityId();
    final URI uri = Objects.requireNonNull(entry.metadataUri);
    log.debug("Fetching the metadata of {} from {}", entityId, uri);
    Failure failure;
    try {
      final Map<String, Object> metadata = Objects.requireNonNull(this.metadataFetcher).metadata(uri);
      final Object issuer = metadata.get(ISSUER);
      if (entityId.getValue().equals(issuer)) {
        final ResolvedMetadata resolved = ResolvedMetadata.of(Map.of(this.entityType.getValue(), metadata));
        if (entry.metadataFetched && metadataChanged(entry.configured.getMetadata(), resolved)) {
          log.debug("The metadata of {} from {} has changed", entityId, uri);
        }
        entry.configured = PeerRecord.valid(entityId, this.name, resolved, Set.of(), null);
        entry.metadataFetched = true;
        log.debug("Got the metadata of {} from {}", entityId, uri);
        return null;
      }
      failure = new Failure("The issuer of the metadata at %s is %s, not the entity identifier".formatted(uri, issuer),
          ErrorCodes.FETCH_INVALID_RESPONSE);
    }
    catch (final FederationException e) {
      failure = new Failure("The metadata at %s could not be obtained: %s".formatted(uri, e.getMessage()),
          e.getErrorCode());
    }
    entry.failed = true;
    if (entry.metadataFetched) {
      log.warn("The metadata of {} could not be renewed, the metadata held is kept: {}", entityId, failure.reason());
      return null;
    }
    log.info("The metadata of {} could not be obtained: {}", entityId, failure.reason());
    entry.pending = true;
    return failure;
  }

  /**
   * Gives the metadata of the Entity Type of a configured peer that its keys are resolved from: without a
   * {@code signed_jwks_uri}, which cannot be verified.
   *
   * @param configured the configured record
   * @return the metadata, or {@code null} if it has a {@code signed_jwks_uri} but neither {@code jwks} nor
   *     {@code jwks_uri}, or no metadata of the Entity Type
   */
  private @Nullable Map<String, Object> keyMetadata(final @NonNull PeerRecord configured) {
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
   * @param errorCode the error code of why the peer is invalid, or {@code null} if it is not known
   * @param data the application's data, or {@code null}
   * @return the record
   */
  private @NonNull PeerRecord record(final @NonNull PeerRecord configured, final @NonNull PeerState state,
      final @NonNull ResolvedMetadata metadata, final @Nullable EntityJwks keys, final @Nullable String reason,
      final @Nullable String errorCode, final @Nullable PeerData data) {
    return new PeerRecord(configured.getEntityId(), state, this.name, metadata, keys,
        configured.getAssignedTrustMarkTypes(), null, List.of(), Map.of(), null, null, null, reason, errorCode, null,
        null, data);
  }

  /**
   * Tells whether metadata has changed.
   *
   * @param before the metadata before, or {@code null}
   * @param after the metadata after, or {@code null}
   * @return whether they differ
   */
  private static boolean metadataChanged(final @Nullable ResolvedMetadata before,
      final @Nullable ResolvedMetadata after) {
    return before == null || after == null ? before != after : !before.getMetadata().equals(after.getMetadata());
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
   * Why a configured peer is invalid.
   *
   * @param reason the reason
   * @param errorCode the error code
   */
  private record Failure(@NonNull String reason, @NonNull String errorCode) {
  }

  /**
   * A configured peer and its current record.
   *
   */
  private static final class Entry {

    /** The lock that the reads and updates of the entry take. */
    private final Object lock = new Object();

    /** The URL of the metadata, or {@code null} for a peer given as a record. */
    private final @Nullable URI metadataUri;

    /** The record as configured, or, for a peer given by a URL, with the metadata last fetched. */
    private PeerRecord configured;

    /** The current record, or {@code null} before the first read. */
    private @Nullable PeerRecord current;

    /** Whether the metadata or the keys could not be obtained, so that the next read tries again. */
    private boolean pending;

    /** Whether the metadata or the keys could not be obtained at the last evaluation. */
    private boolean failed;

    /** Whether the metadata of a peer given by a URL has been fetched. */
    private boolean metadataFetched;

    /**
     * Constructor.
     *
     * @param configured the record as configured
     * @param metadataUri the URL of the metadata, or {@code null}
     */
    private Entry(final @NonNull PeerRecord configured, final @Nullable URI metadataUri) {
      this.configured = configured;
      this.metadataUri = metadataUri;
    }
  }

}
