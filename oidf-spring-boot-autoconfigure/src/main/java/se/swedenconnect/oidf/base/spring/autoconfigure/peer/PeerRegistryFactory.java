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
package se.swedenconnect.oidf.base.spring.autoconfigure.peer;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.util.ClassUtils;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.MetadataFetcher;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustedEntities;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerJobs;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerSettings;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerSource;
import se.swedenconnect.oidf.base.trust.peer.PeerDataCodec;
import se.swedenconnect.oidf.base.trust.peer.PeerFilter;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.oidf.base.trust.peer.PeerRegistry;
import se.swedenconnect.oidf.base.trust.peer.PeerSource;
import se.swedenconnect.oidf.base.trust.peer.PeerUpdateStrategy;
import se.swedenconnect.oidf.base.trust.peer.PeerValidator;
import se.swedenconnect.oidf.base.trust.peer.StaticPeerSource;
import se.swedenconnect.oidf.base.trust.peer.discovery.ListingPeerDiscovery;
import se.swedenconnect.oidf.base.trust.peer.discovery.PeerDiscovery;
import se.swedenconnect.oidf.base.trust.peer.discovery.TrustMarkedPeerDiscovery;
import se.swedenconnect.oidf.base.trust.peer.resolve.LocalPeerResolver;
import se.swedenconnect.oidf.base.trust.peer.resolve.PeerResolver;
import se.swedenconnect.oidf.base.trust.peer.resolve.ResolverPeerResolver;
import se.swedenconnect.oidf.base.trust.peer.store.InMemoryPeerStore;
import se.swedenconnect.oidf.base.trust.peer.store.PeerStore;
import se.swedenconnect.oidf.base.trust.resolution.EntityResolver;
import se.swedenconnect.oidf.base.trust.resolution.FederationResolverClient;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;
import se.swedenconnect.oidf.base.trust.trustmark.LifetimeTrustMarkStatusPolicy;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Creates a {@link ConfiguredPeerRegistry} from its properties and the beans it needs, with messages that name the
 * property.
 *
 * @author Martin Lindström
 */
final class PeerRegistryFactory {

  /** The name of the source of the configured peers. */
  static final String CONFIGURED_SOURCE = "configured";

  /** The metadata parameter of keys that a configured peer cannot use. */
  private static final String SIGNED_JWKS_URI = "signed_jwks_uri";

  // Hidden
  private PeerRegistryFactory() {
  }

  /**
   * Creates a registry.
   *
   * @param name the name of the registry
   * @param properties the checked settings of the registry
   * @param beanFactory the bean factory
   * @return the registry with its jobs
   * @throws IllegalStateException if the settings cannot be used
   */
  static @NonNull ConfiguredPeerRegistry create(final @NonNull String name,
      final PeersProperties.@NonNull Registry properties, final @NonNull ListableBeanFactory beanFactory)
      throws IllegalStateException {
    final String property = "%s.registries.%s".formatted(PeersProperties.PROPERTY, name);
    final ClockSettings clockSettings = beanFactory.getBean(ClockSettings.class);
    final FederationListeners listeners = beanFactory.getBean(FederationListeners.class);
    final JwksResolver jwksResolver = beanFactory.getBean(JwksResolver.class);
    final FederationClient client = beanFactory.getBean(FederationClient.class);
    final PeerRegistryCustomizer customizer = beanFactory.getBean(PeerRegistryCustomizers.class).get(name);
    final PeerValidator validator = customizer != null ? customizer.getValidator() : null;
    final PeerDataCodec codec = customizer != null ? customizer.getDataCodec() : null;

    final EntityType entityType = new EntityType(Objects.requireNonNull(properties.getEntityType()));
    final EntityTrust entityTrust = beanFactory.getBean(
        OidfTrustAutoConfiguration.CONTEXT_BEAN_PREFIX + properties.getTrustContext(), EntityTrust.class);
    final List<EntityID> trustAnchors =
        TrustedEntities.entityIds(properties.getTrustAnchors(), property + ".trust-anchors");

    final PeerResolver resolver = properties.getResolver() != null
        ? new ResolverPeerResolver(beanFactory.getBean(FederationResolverClient.class),
            TrustedEntities.entityId(properties.getResolver(), property + ".resolver"), entityTrust)
        : new LocalPeerResolver(beanFactory.getBean(EntityResolver.class), entityTrust);

    final PeerStore store = store(name, properties, property, customizer, codec, beanFactory, clockSettings);
    final PeersProperties.Settings settings = properties.getSettings();
    final FederationPeerSource federationSource;
    try {
      federationSource = new FederationPeerSource(entityType, entityTrust,
          trustAnchors.isEmpty() ? null : trustAnchors, resolver, jwksResolver, store, validator,
          customizer != null ? customizer.getPlugins() : null, null,
          new FederationPeerSettings(settings.getExpiryThreshold(), settings.getRetryDelay(),
              settings.getNotFoundTime(), settings.getMissingTrustMarkTime(), settings.isKeepUntilExpiry(),
              settings.isResolveOnMiss()),
          listeners, clockSettings);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("%s is invalid: %s".formatted(property, e.getMessage()), e);
    }

    final List<PeerSource> sources = new ArrayList<>();
    if (!properties.getStaticPeers().isEmpty()) {
      sources.add(staticSource(entityType, properties.getStaticPeers(), property + ".static-peers", jwksResolver,
          client, validator));
    }
    sources.add(federationSource);
    final PeerRegistry registry = new PeerRegistry(sources, filter(properties.getFilter(), property + ".filter"),
        clockSettings);

    final TrustProperties.TrustMarkStatus status =
        beanFactory.getBean(OidfConfigurationProperties.class).getTrust().getResolution().getTrustMarkStatus();
    final FederationPeerJobs jobs;
    try {
      jobs = new FederationPeerJobs(federationSource, updateStrategy(properties.getUpdateStrategy()),
          discoveries(properties.getDiscovery(), property + ".discovery", client, entityType),
          new LifetimeTrustMarkStatusPolicy(status.getLifetimeLimit(), status.getMaxStatusAge()),
          properties.getJobs().getLeaseTime(), clockSettings);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("%s is invalid: %s".formatted(property, e.getMessage()), e);
    }
    return new ConfiguredPeerRegistry(name, registry, jobs, properties.getJobs());
  }

  /**
   * Creates the store of a registry.
   *
   * @param name the name of the registry
   * @param properties the settings of the registry
   * @param property the property that holds the registry, for the messages
   * @param customizer the customizer, or {@code null}
   * @param codec the codec, or {@code null}
   * @param beanFactory the bean factory
   * @param clockSettings the clock settings
   * @return the store
   * @throws IllegalStateException if the store cannot be created
   */
  private static @NonNull PeerStore store(final @NonNull String name,
      final PeersProperties.@NonNull Registry properties, final @NonNull String property,
      final @Nullable PeerRegistryCustomizer customizer, final @Nullable PeerDataCodec codec,
      final @NonNull ListableBeanFactory beanFactory,
      final @NonNull ClockSettings clockSettings) throws IllegalStateException {
    final String storeProperty = property + ".store";
    return switch (properties.getStore()) {
      case MEMORY -> new InMemoryPeerStore(null, properties.getCacheFile(), codec, clockSettings);
      case REDIS -> {
        if (!ClassUtils.isPresent("org.springframework.data.redis.core.StringRedisTemplate",
            PeerRegistryFactory.class.getClassLoader())) {
          throw new IllegalStateException("%s is redis, but Spring Data Redis is not on the class path"
              .formatted(storeProperty));
        }
        yield RedisPeerStores.create(beanFactory, properties.getRedisKeyPrefix() != null
            ? properties.getRedisKeyPrefix()
            : "oidf:peers:%s:".formatted(name), codec, clockSettings, storeProperty);
      }
      case OTHER -> {
        final PeerStore store = customizer != null ? customizer.getStore() : null;
        if (store == null) {
          throw new IllegalStateException("%s is other, but no PeerRegistryCustomizer for '%s' gives a store"
              .formatted(storeProperty, name));
        }
        yield store;
      }
    };
  }

  /**
   * Creates the source of the configured peers.
   *
   * @param entityType the Entity Type of the registry
   * @param peers the checked configured peers
   * @param property the property that holds them, for the messages
   * @param jwksResolver resolves the keys
   * @param client the federation client, which fetches metadata from URLs
   * @param validator the validator, or {@code null}
   * @return the source
   * @throws IllegalStateException if the settings cannot be used
   */
  private static @NonNull StaticPeerSource staticSource(final @NonNull EntityType entityType,
      final @NonNull List<PeersProperties.StaticPeer> peers, final @NonNull String property,
      final @NonNull JwksResolver jwksResolver, final @NonNull FederationClient client,
      final @Nullable PeerValidator validator) throws IllegalStateException {
    final List<PeerRecord> records = new ArrayList<>();
    final Map<EntityID, URI> metadataUris = new LinkedHashMap<>();
    for (int i = 0; i < peers.size(); i++) {
      final PeersProperties.StaticPeer peer = peers.get(i);
      final String peerProperty = "%s[%d]".formatted(property, i);
      final EntityID entityId = TrustedEntities.entityId(peer.getEntityId(), peerProperty + ".entity-id");
      if (peer.getMetadataUri() != null) {
        metadataUris.put(entityId, peer.getMetadataUri());
        continue;
      }
      final Map<String, Map<String, Object>> metadata = new LinkedHashMap<>();
      for (int j = 0; j < peer.getMetadata().size(); j++) {
        final PeersProperties.Metadata entry = peer.getMetadata().get(j);
        final String metadataProperty = "%s.metadata[%d]".formatted(peerProperty, j);
        final Map<String, Object> json = entry.getJson() != null
            ? jsonObject(entry.getJson(), metadataProperty + ".json")
            : jsonObject(TrustedEntities.read(Objects.requireNonNull(entry.getJsonResource()),
                metadataProperty + ".json-resource"), metadataProperty + ".json-resource");
        if (json.containsKey(SIGNED_JWKS_URI)) {
          throw new IllegalStateException(("%s has a signed_jwks_uri, which a configured peer cannot use, since it has "
              + "no Federation Entity Keys to verify it").formatted(metadataProperty));
        }
        metadata.put(Objects.requireNonNull(entry.getEntityType()), json);
      }
      records.add(PeerRecord.valid(entityId, CONFIGURED_SOURCE, ResolvedMetadata.of(metadata), Set.of(), null));
    }
    if (!metadataUris.isEmpty() && !(client instanceof MetadataFetcher)) {
      throw new IllegalStateException("%s has a metadata-uri, but the FederationClient bean cannot fetch metadata"
          .formatted(property));
    }
    try {
      return new StaticPeerSource(CONFIGURED_SOURCE, entityType, records, metadataUris, jwksResolver,
          client instanceof final MetadataFetcher fetcher ? fetcher : null, validator);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("%s is invalid: %s".formatted(property, e.getMessage()), e);
    }
  }

  /**
   * Creates the filter of a registry: all the conditions that are given.
   *
   * @param filter the checked filter settings
   * @param property the property that holds them, for the messages
   * @return the filter, or {@code null} to accept every peer
   */
  private static @Nullable PeerFilter filter(final PeersProperties.@NonNull Filter filter,
      final @NonNull String property) {
    final List<PeerFilter> filters = new ArrayList<>();
    if (!filter.getAllowList().isEmpty()) {
      filters.add(PeerFilter.allowList(TrustedEntities.entityIds(filter.getAllowList(), property + ".allow-list")));
    }
    if (!filter.getBlockList().isEmpty()) {
      filters.add(PeerFilter.blockList(TrustedEntities.entityIds(filter.getBlockList(), property + ".block-list")));
    }
    if (!filter.getTrustMarkGroups().isEmpty()) {
      filters.add(PeerFilter.trustMarks(
          filter.getTrustMarkGroups().stream().map(PeersProperties.TrustMarkGroup::getTypes).toList()));
    }
    if (filter.getTrustChainThrough() != null) {
      filters.add(PeerFilter.under(
          TrustedEntities.entityId(filter.getTrustChainThrough(), property + ".trust-chain-through")));
    }
    return switch (filters.size()) {
      case 0 -> null;
      case 1 -> filters.getFirst();
      default -> PeerFilter.allOf(filters.toArray(PeerFilter[]::new));
    };
  }

  /**
   * Creates the update strategy.
   *
   * @param strategy the settings
   * @return the strategy
   */
  private static @NonNull PeerUpdateStrategy updateStrategy(final PeersProperties.@NonNull UpdateStrategy strategy) {
    return strategy.getInterval() != null
        ? PeerUpdateStrategy.interval(strategy.getInterval())
        : PeerUpdateStrategy.lifetimeFactor(strategy.getLifetimeFactor());
  }

  /**
   * Creates the discoveries.
   *
   * @param discovery the checked discovery settings
   * @param property the property that holds them, for the messages
   * @param client the federation client
   * @param entityType the Entity Type of the registry
   * @return the discoveries
   */
  private static @NonNull List<PeerDiscovery> discoveries(final PeersProperties.@NonNull Discovery discovery,
      final @NonNull String property, final @NonNull FederationClient client, final @NonNull EntityType entityType) {
    final List<PeerDiscovery> discoveries = new ArrayList<>();
    for (int i = 0; i < discovery.getListings().size(); i++) {
      final PeersProperties.Listing listing = discovery.getListings().get(i);
      discoveries.add(new ListingPeerDiscovery(client,
          TrustedEntities.entityId(listing.getEntityId(), "%s.listings[%d].entity-id".formatted(property, i)), null,
          null, listing.getMaxDepth(), listing.getMaxEntities(), listing.getMaxRequests()));
    }
    for (int i = 0; i < discovery.getTrustMarked().size(); i++) {
      final PeersProperties.TrustMarked trustMarked = discovery.getTrustMarked().get(i);
      discoveries.add(new TrustMarkedPeerDiscovery(client,
          TrustedEntities.entityId(trustMarked.getIssuer(), "%s.trust-marked[%d].issuer".formatted(property, i)),
          Objects.requireNonNull(trustMarked.getType()), entityType));
    }
    return discoveries;
  }

  /**
   * Parses a JSON object.
   *
   * @param json the JSON
   * @param property the property, for the message
   * @return the object
   * @throws IllegalStateException if the value is not a JSON object
   */
  private static @NonNull Map<String, Object> jsonObject(final @NonNull String json, final @NonNull String property)
      throws IllegalStateException {
    try {
      return JSONObjectUtils.parse(json);
    }
    catch (final ParseException e) {
      throw new IllegalStateException("%s is not a JSON object: %s".formatted(property, e.getMessage()), e);
    }
  }

}
