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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.NestedConfigurationProperty;
import org.springframework.core.io.Resource;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.ValidatableProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustedEntityProperties;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The peer registries, under {@code oidf.peers}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class PeersProperties implements ValidatableProperties {

  /** The property that holds these settings. */
  public static final String PROPERTY = OidfConfigurationProperties.PREFIX + ".peers";

  /**
   * The peer registries by name. Each holds the peers of one Entity Type.
   */
  private final @NonNull Map<String, Registry> registries = new LinkedHashMap<>();

  /**
   * Checks the settings of each registry.
   *
   * @param property the full property that holds these settings, {@value #PROPERTY}
   * @throws IllegalArgumentException if the settings are not valid
   */
  @Override
  public void validate(final @NonNull String property) throws IllegalArgumentException {
    this.registries.forEach((name, registry) -> registry.validate("%s.registries.%s".formatted(property, name)));
  }

  /**
   * Gets the peer registries by name.
   *
   * @return the registries
   */
  public @NonNull Map<String, Registry> getRegistries() {
    return this.registries;
  }

  /**
   * The kinds of peer store.
   */
  public enum StoreType {

    /** A store in memory, optionally saved to a cache file. */
    MEMORY,

    /** A store in Redis, with the application's {@code StringRedisTemplate}. */
    REDIS,

    /** The store given by the application's {@code PeerRegistryCustomizer}. */
    OTHER
  }

  /**
   * A peer registry: the peers of one Entity Type in one trust context.
   */
  public static class Registry implements ValidatableProperties {

    /**
     * Whether the registry is the primary PeerRegistry bean. Required as true on one registry when there are several.
     */
    private boolean primary;

    /**
     * The Entity Type of the peers, for example openid_provider.
     */
    private @Nullable String entityType;

    /**
     * The name of the trust context in oidf.trust.contexts that the peers are resolved in.
     */
    private @Nullable String trustContext;

    /**
     * The Trust Anchors to resolve against, in the order of preference. The default is all trusted entities of the
     * trust context.
     */
    private final @NonNull List<String> trustAnchors = new ArrayList<>();

    /**
     * The entity identifier of a federation resolver in oidf.resolver.resolvers that resolves the peers. Without it,
     * the peers are resolved locally.
     */
    private @Nullable String resolver;

    /**
     * The store of the records.
     */
    private @NonNull StoreType store = StoreType.MEMORY;

    /**
     * The file where the store in memory saves its records between restarts.
     */
    private @Nullable Path cacheFile;

    /**
     * The prefix of the Redis keys, for the store redis. The default is "oidf:peers:" followed by the name of the
     * registry and a colon, so that registries do not share keys.
     */
    private @Nullable String redisKeyPrefix;

    /**
     * The settings of the federation peers.
     */
    @NestedConfigurationProperty
    private final @NonNull Settings settings = new Settings();

    /**
     * When the renewal resolves a peer again.
     */
    @NestedConfigurationProperty
    private final @NonNull UpdateStrategy updateStrategy = new UpdateStrategy();

    /**
     * Which peers are held.
     */
    @NestedConfigurationProperty
    private final @NonNull Filter filter = new Filter();

    /**
     * How the peers are found.
     */
    @NestedConfigurationProperty
    private final @NonNull Discovery discovery = new Discovery();

    /**
     * The intervals of the background jobs.
     */
    @NestedConfigurationProperty
    private final @NonNull Jobs jobs = new Jobs();

    /**
     * Peers given in the configuration, outside the federation.
     */
    private final @NonNull List<StaticPeer> staticPeers = new ArrayList<>();

    /**
     * Checks the settings: an Entity Type and a trust context, valid entity identifiers, and valid configured peers.
     *
     * @param property the full property that holds the registry
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      requireText(this.entityType, property + ".entity-type");
      requireText(this.trustContext, property + ".trust-context");
      for (int i = 0; i < this.trustAnchors.size(); i++) {
        TrustedEntityProperties.validateEntityId(this.trustAnchors.get(i),
            "%s.trust-anchors[%d]".formatted(property, i));
      }
      if (this.resolver != null) {
        TrustedEntityProperties.validateEntityId(this.resolver, property + ".resolver");
      }
      if (this.cacheFile != null && this.store != StoreType.MEMORY) {
        throw new IllegalArgumentException("%s.cache-file can only be given with store memory".formatted(property));
      }
      this.filter.validate(property + ".filter");
      this.discovery.validate(property + ".discovery");
      for (int i = 0; i < this.staticPeers.size(); i++) {
        this.staticPeers.get(i).validate("%s.static-peers[%d]".formatted(property, i));
      }
    }

    /**
     * Tells whether the registry is the primary bean.
     *
     * @return whether the registry is primary
     */
    public boolean isPrimary() {
      return this.primary;
    }

    /**
     * Sets whether the registry is the primary bean.
     *
     * @param primary whether the registry is primary
     */
    public void setPrimary(final boolean primary) {
      this.primary = primary;
    }

    /**
     * Gets the Entity Type of the peers.
     *
     * @return the Entity Type, or {@code null} if not set
     */
    public @Nullable String getEntityType() {
      return this.entityType;
    }

    /**
     * Sets the Entity Type of the peers.
     *
     * @param entityType the Entity Type
     */
    public void setEntityType(final @Nullable String entityType) {
      this.entityType = entityType;
    }

    /**
     * Gets the name of the trust context.
     *
     * @return the name, or {@code null} if not set
     */
    public @Nullable String getTrustContext() {
      return this.trustContext;
    }

    /**
     * Sets the name of the trust context.
     *
     * @param trustContext the name
     */
    public void setTrustContext(final @Nullable String trustContext) {
      this.trustContext = trustContext;
    }

    /**
     * Gets the Trust Anchors to resolve against.
     *
     * @return the entity identifiers, empty for all trusted entities of the trust context
     */
    public @NonNull List<String> getTrustAnchors() {
      return this.trustAnchors;
    }

    /**
     * Gets the federation resolver that resolves the peers.
     *
     * @return the entity identifier, or {@code null} to resolve locally
     */
    public @Nullable String getResolver() {
      return this.resolver;
    }

    /**
     * Sets the federation resolver that resolves the peers.
     *
     * @param resolver the entity identifier, or {@code null} to resolve locally
     */
    public void setResolver(final @Nullable String resolver) {
      this.resolver = resolver;
    }

    /**
     * Gets the store of the records.
     *
     * @return the store
     */
    public @NonNull StoreType getStore() {
      return this.store;
    }

    /**
     * Sets the store of the records.
     *
     * @param store the store
     */
    public void setStore(final @NonNull StoreType store) {
      this.store = store;
    }

    /**
     * Gets the cache file of the store in memory.
     *
     * @return the file, or {@code null} for none
     */
    public @Nullable Path getCacheFile() {
      return this.cacheFile;
    }

    /**
     * Sets the cache file of the store in memory.
     *
     * @param cacheFile the file, or {@code null} for none
     */
    public void setCacheFile(final @Nullable Path cacheFile) {
      this.cacheFile = cacheFile;
    }

    /**
     * Gets the prefix of the Redis keys.
     *
     * @return the prefix, or {@code null} for "oidf:peers:" followed by the name of the registry and a colon
     */
    public @Nullable String getRedisKeyPrefix() {
      return this.redisKeyPrefix;
    }

    /**
     * Sets the prefix of the Redis keys.
     *
     * @param redisKeyPrefix the prefix, or {@code null} for "oidf:peers:" followed by the name of the registry and
     *     a colon
     */
    public void setRedisKeyPrefix(final @Nullable String redisKeyPrefix) {
      this.redisKeyPrefix = redisKeyPrefix;
    }

    /**
     * Gets the settings of the federation peers.
     *
     * @return the settings
     */
    public @NonNull Settings getSettings() {
      return this.settings;
    }

    /**
     * Gets when the renewal resolves a peer again.
     *
     * @return the update strategy
     */
    public @NonNull UpdateStrategy getUpdateStrategy() {
      return this.updateStrategy;
    }

    /**
     * Gets which peers are held.
     *
     * @return the filter
     */
    public @NonNull Filter getFilter() {
      return this.filter;
    }

    /**
     * Gets how the peers are found.
     *
     * @return the discovery settings
     */
    public @NonNull Discovery getDiscovery() {
      return this.discovery;
    }

    /**
     * Gets the intervals of the background jobs.
     *
     * @return the job settings
     */
    public @NonNull Jobs getJobs() {
      return this.jobs;
    }

    /**
     * Gets the configured peers.
     *
     * @return the configured peers
     */
    public @NonNull List<StaticPeer> getStaticPeers() {
      return this.staticPeers;
    }
  }

  /**
   * The settings of the federation peers.
   */
  public static class Settings {

    /**
     * How long a peer may be used after it has expired, when it cannot be renewed.
     */
    private @NonNull Duration expiryThreshold = Duration.ZERO;

    /**
     * How long after a failed attempt an expired peer is not resolved again when it is read.
     */
    private @NonNull Duration retryDelay = Duration.ofSeconds(30);

    /**
     * How long a not-found record is kept.
     */
    private @NonNull Duration notFoundTime = Duration.ofMinutes(5);

    /**
     * How long a trust mark type that the issuer did not have is not asked for again.
     */
    private @NonNull Duration missingTrustMarkTime = Duration.ofHours(1);

    /**
     * Whether a held peer that the federation no longer knows is kept until it expires.
     */
    private boolean keepUntilExpiry = true;

    /**
     * Whether a peer that is not held is resolved when it is looked up.
     */
    private boolean resolveOnMiss = true;

    /**
     * Gets how long a peer may be used after it has expired.
     *
     * @return the time
     */
    public @NonNull Duration getExpiryThreshold() {
      return this.expiryThreshold;
    }

    /**
     * Sets how long a peer may be used after it has expired.
     *
     * @param expiryThreshold the time
     */
    public void setExpiryThreshold(final @NonNull Duration expiryThreshold) {
      this.expiryThreshold = expiryThreshold;
    }

    /**
     * Gets how long after a failed attempt an expired peer is not resolved again.
     *
     * @return the time
     */
    public @NonNull Duration getRetryDelay() {
      return this.retryDelay;
    }

    /**
     * Sets how long after a failed attempt an expired peer is not resolved again.
     *
     * @param retryDelay the time
     */
    public void setRetryDelay(final @NonNull Duration retryDelay) {
      this.retryDelay = retryDelay;
    }

    /**
     * Gets how long a not-found record is kept.
     *
     * @return the time
     */
    public @NonNull Duration getNotFoundTime() {
      return this.notFoundTime;
    }

    /**
     * Sets how long a not-found record is kept.
     *
     * @param notFoundTime the time
     */
    public void setNotFoundTime(final @NonNull Duration notFoundTime) {
      this.notFoundTime = notFoundTime;
    }

    /**
     * Gets how long a missing trust mark type is not asked for again.
     *
     * @return the time
     */
    public @NonNull Duration getMissingTrustMarkTime() {
      return this.missingTrustMarkTime;
    }

    /**
     * Sets how long a missing trust mark type is not asked for again.
     *
     * @param missingTrustMarkTime the time
     */
    public void setMissingTrustMarkTime(final @NonNull Duration missingTrustMarkTime) {
      this.missingTrustMarkTime = missingTrustMarkTime;
    }

    /**
     * Tells whether a peer that the federation no longer knows is kept until it expires.
     *
     * @return whether it is kept
     */
    public boolean isKeepUntilExpiry() {
      return this.keepUntilExpiry;
    }

    /**
     * Sets whether a peer that the federation no longer knows is kept until it expires.
     *
     * @param keepUntilExpiry whether it is kept
     */
    public void setKeepUntilExpiry(final boolean keepUntilExpiry) {
      this.keepUntilExpiry = keepUntilExpiry;
    }

    /**
     * Tells whether a peer that is not held is resolved when it is looked up.
     *
     * @return whether it is resolved
     */
    public boolean isResolveOnMiss() {
      return this.resolveOnMiss;
    }

    /**
     * Sets whether a peer that is not held is resolved when it is looked up.
     *
     * @param resolveOnMiss whether it is resolved
     */
    public void setResolveOnMiss(final boolean resolveOnMiss) {
      this.resolveOnMiss = resolveOnMiss;
    }
  }

  /**
   * When the renewal resolves a peer again: at a share of the lifetime of its Entity Configuration, or at a fixed
   * interval.
   */
  public static class UpdateStrategy {

    /**
     * The share of the lifetime of the peer's Entity Configuration that remains when the peer is resolved again.
     */
    private double lifetimeFactor = 0.5;

    /**
     * A fixed interval after which the peer is resolved again. If given, it is used instead of the lifetime factor.
     */
    private @Nullable Duration interval;

    /**
     * Gets the share of the lifetime that remains when the peer is resolved again.
     *
     * @return the share
     */
    public double getLifetimeFactor() {
      return this.lifetimeFactor;
    }

    /**
     * Sets the share of the lifetime that remains when the peer is resolved again.
     *
     * @param lifetimeFactor the share
     */
    public void setLifetimeFactor(final double lifetimeFactor) {
      this.lifetimeFactor = lifetimeFactor;
    }

    /**
     * Gets the fixed interval.
     *
     * @return the interval, or {@code null} to use the lifetime factor
     */
    public @Nullable Duration getInterval() {
      return this.interval;
    }

    /**
     * Sets the fixed interval.
     *
     * @param interval the interval, or {@code null} to use the lifetime factor
     */
    public void setInterval(final @Nullable Duration interval) {
      this.interval = interval;
    }
  }

  /**
   * Which peers are held. All conditions that are given must hold.
   */
  public static class Filter implements ValidatableProperties {

    /**
     * The only peers that are held.
     */
    private final @NonNull List<String> allowList = new ArrayList<>();

    /**
     * Peers that are never held.
     */
    private final @NonNull List<String> blockList = new ArrayList<>();

    /**
     * Groups of trust mark types: a peer is held if it has all types of at least one group.
     */
    private final @NonNull List<TrustMarkGroup> trustMarkGroups = new ArrayList<>();

    /**
     * An entity, an Intermediate or a Trust Anchor, that the trust chain of a peer must pass through.
     */
    private @Nullable String trustChainThrough;

    /**
     * Checks the settings: valid entity identifiers, and groups that are not empty.
     *
     * @param property the full property that holds the filter
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      for (int i = 0; i < this.allowList.size(); i++) {
        TrustedEntityProperties.validateEntityId(this.allowList.get(i), "%s.allow-list[%d]".formatted(property, i));
      }
      for (int i = 0; i < this.blockList.size(); i++) {
        TrustedEntityProperties.validateEntityId(this.blockList.get(i), "%s.block-list[%d]".formatted(property, i));
      }
      for (int i = 0; i < this.trustMarkGroups.size(); i++) {
        if (this.trustMarkGroups.get(i).getTypes().isEmpty()) {
          throw new IllegalArgumentException("%s.trust-mark-groups[%d].types must not be empty".formatted(property, i));
        }
      }
      if (this.trustChainThrough != null) {
        TrustedEntityProperties.validateEntityId(this.trustChainThrough, property + ".trust-chain-through");
      }
    }

    /**
     * Gets the only peers that are held.
     *
     * @return the entity identifiers, empty for no allow list
     */
    public @NonNull List<String> getAllowList() {
      return this.allowList;
    }

    /**
     * Gets the peers that are never held.
     *
     * @return the entity identifiers
     */
    public @NonNull List<String> getBlockList() {
      return this.blockList;
    }

    /**
     * Gets the groups of trust mark types.
     *
     * @return the groups
     */
    public @NonNull List<TrustMarkGroup> getTrustMarkGroups() {
      return this.trustMarkGroups;
    }

    /**
     * Gets the entity that the trust chain of a peer must pass through.
     *
     * @return the entity identifier, or {@code null} for none
     */
    public @Nullable String getTrustChainThrough() {
      return this.trustChainThrough;
    }

    /**
     * Sets the entity that the trust chain of a peer must pass through.
     *
     * @param trustChainThrough the entity identifier, or {@code null} for none
     */
    public void setTrustChainThrough(final @Nullable String trustChainThrough) {
      this.trustChainThrough = trustChainThrough;
    }
  }

  /**
   * A group of trust mark types that a peer must all have.
   */
  public static class TrustMarkGroup {

    /**
     * The trust mark types.
     */
    private final @NonNull List<String> types = new ArrayList<>();

    /**
     * Gets the trust mark types.
     *
     * @return the types
     */
    public @NonNull List<String> getTypes() {
      return this.types;
    }
  }

  /**
   * How the peers are found: subordinate listings and trust-marked entities listings.
   */
  public static class Discovery implements ValidatableProperties {

    /**
     * Subordinate listings of a Trust Anchor or an Intermediate.
     */
    private final @NonNull List<Listing> listings = new ArrayList<>();

    /**
     * Trust-marked entities listings of a trust mark issuer.
     */
    private final @NonNull List<TrustMarked> trustMarked = new ArrayList<>();

    /**
     * Checks the settings: valid entity identifiers, and a trust mark type for each trust-marked listing.
     *
     * @param property the full property that holds the discovery settings
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      for (int i = 0; i < this.listings.size(); i++) {
        TrustedEntityProperties.validateEntityId(this.listings.get(i).getEntityId(),
            "%s.listings[%d].entity-id".formatted(property, i));
      }
      for (int i = 0; i < this.trustMarked.size(); i++) {
        final String trustMarkedProperty = "%s.trust-marked[%d]".formatted(property, i);
        TrustedEntityProperties.validateEntityId(this.trustMarked.get(i).getIssuer(), trustMarkedProperty + ".issuer");
        requireText(this.trustMarked.get(i).getType(), trustMarkedProperty + ".type");
      }
    }

    /**
     * Gets the subordinate listings.
     *
     * @return the listings
     */
    public @NonNull List<Listing> getListings() {
      return this.listings;
    }

    /**
     * Gets the trust-marked entities listings.
     *
     * @return the listings
     */
    public @NonNull List<TrustMarked> getTrustMarked() {
      return this.trustMarked;
    }
  }

  /**
   * A subordinate listing of a Trust Anchor or an Intermediate.
   */
  public static class Listing {

    /**
     * The entity whose subordinates are listed.
     */
    private @Nullable String entityId;

    /**
     * How many levels of Intermediates below the entity are listed too. 0 lists the entity's subordinates only.
     */
    private int maxDepth = 0;

    /**
     * The limit on the number of entities found.
     */
    private int maxEntities = 10000;

    /**
     * The limit on the number of requests.
     */
    private int maxRequests = 1000;

    /**
     * Gets the entity whose subordinates are listed.
     *
     * @return the entity identifier, or {@code null} if not set
     */
    public @Nullable String getEntityId() {
      return this.entityId;
    }

    /**
     * Sets the entity whose subordinates are listed.
     *
     * @param entityId the entity identifier
     */
    public void setEntityId(final @Nullable String entityId) {
      this.entityId = entityId;
    }

    /**
     * Gets how many levels of Intermediates are listed too.
     *
     * @return the number of levels
     */
    public int getMaxDepth() {
      return this.maxDepth;
    }

    /**
     * Sets how many levels of Intermediates are listed too.
     *
     * @param maxDepth the number of levels
     */
    public void setMaxDepth(final int maxDepth) {
      this.maxDepth = maxDepth;
    }

    /**
     * Gets the limit on the number of entities.
     *
     * @return the limit
     */
    public int getMaxEntities() {
      return this.maxEntities;
    }

    /**
     * Sets the limit on the number of entities.
     *
     * @param maxEntities the limit
     */
    public void setMaxEntities(final int maxEntities) {
      this.maxEntities = maxEntities;
    }

    /**
     * Gets the limit on the number of requests.
     *
     * @return the limit
     */
    public int getMaxRequests() {
      return this.maxRequests;
    }

    /**
     * Sets the limit on the number of requests.
     *
     * @param maxRequests the limit
     */
    public void setMaxRequests(final int maxRequests) {
      this.maxRequests = maxRequests;
    }
  }

  /**
   * A trust-marked entities listing.
   */
  public static class TrustMarked {

    /**
     * The trust mark issuer.
     */
    private @Nullable String issuer;

    /**
     * The trust mark type.
     */
    private @Nullable String type;

    /**
     * Gets the trust mark issuer.
     *
     * @return the issuer, or {@code null} if not set
     */
    public @Nullable String getIssuer() {
      return this.issuer;
    }

    /**
     * Sets the trust mark issuer.
     *
     * @param issuer the issuer
     */
    public void setIssuer(final @Nullable String issuer) {
      this.issuer = issuer;
    }

    /**
     * Gets the trust mark type.
     *
     * @return the type, or {@code null} if not set
     */
    public @Nullable String getType() {
      return this.type;
    }

    /**
     * Sets the trust mark type.
     *
     * @param type the type
     */
    public void setType(final @Nullable String type) {
      this.type = type;
    }
  }

  /**
   * The intervals of the background jobs of a registry. A job without an interval is not scheduled.
   */
  public static class Jobs {

    /**
     * How often the peers that are due are resolved again.
     */
    private @Nullable Duration renewInterval;

    /**
     * How often the discoveries run.
     */
    private @Nullable Duration discoverInterval;

    /**
     * How often the status of the held trust marks is checked.
     */
    private @Nullable Duration trustMarkStatusInterval;

    /**
     * How often the plugins are applied again.
     */
    private @Nullable Duration pluginsInterval;

    /**
     * How often the metadata and keys of the configured peers are renewed.
     */
    private @Nullable Duration staticPeersInterval;

    /**
     * The lease time of the job lock, the longest a job may hold it.
     */
    private @NonNull Duration leaseTime = Duration.ofMinutes(10);

    /**
     * Gets how often the peers that are due are resolved again.
     *
     * @return the interval, or {@code null} if the job is not scheduled
     */
    public @Nullable Duration getRenewInterval() {
      return this.renewInterval;
    }

    /**
     * Sets how often the peers that are due are resolved again.
     *
     * @param renewInterval the interval, or {@code null} if the job is not scheduled
     */
    public void setRenewInterval(final @Nullable Duration renewInterval) {
      this.renewInterval = renewInterval;
    }

    /**
     * Gets how often the discoveries run.
     *
     * @return the interval, or {@code null} if the job is not scheduled
     */
    public @Nullable Duration getDiscoverInterval() {
      return this.discoverInterval;
    }

    /**
     * Sets how often the discoveries run.
     *
     * @param discoverInterval the interval, or {@code null} if the job is not scheduled
     */
    public void setDiscoverInterval(final @Nullable Duration discoverInterval) {
      this.discoverInterval = discoverInterval;
    }

    /**
     * Gets how often the status of the held trust marks is checked.
     *
     * @return the interval, or {@code null} if the job is not scheduled
     */
    public @Nullable Duration getTrustMarkStatusInterval() {
      return this.trustMarkStatusInterval;
    }

    /**
     * Sets how often the status of the held trust marks is checked.
     *
     * @param trustMarkStatusInterval the interval, or {@code null} if the job is not scheduled
     */
    public void setTrustMarkStatusInterval(final @Nullable Duration trustMarkStatusInterval) {
      this.trustMarkStatusInterval = trustMarkStatusInterval;
    }

    /**
     * Gets how often the plugins are applied again.
     *
     * @return the interval, or {@code null} if the job is not scheduled
     */
    public @Nullable Duration getPluginsInterval() {
      return this.pluginsInterval;
    }

    /**
     * Sets how often the plugins are applied again.
     *
     * @param pluginsInterval the interval, or {@code null} if the job is not scheduled
     */
    public void setPluginsInterval(final @Nullable Duration pluginsInterval) {
      this.pluginsInterval = pluginsInterval;
    }

    /**
     * Gets how often the configured peers are renewed.
     *
     * @return the interval, or {@code null} if the job is not scheduled
     */
    public @Nullable Duration getStaticPeersInterval() {
      return this.staticPeersInterval;
    }

    /**
     * Sets how often the configured peers are renewed.
     *
     * @param staticPeersInterval the interval, or {@code null} if the job is not scheduled
     */
    public void setStaticPeersInterval(final @Nullable Duration staticPeersInterval) {
      this.staticPeersInterval = staticPeersInterval;
    }

    /**
     * Gets the lease time of the job lock.
     *
     * @return the lease time
     */
    public @NonNull Duration getLeaseTime() {
      return this.leaseTime;
    }

    /**
     * Sets the lease time of the job lock.
     *
     * @param leaseTime the lease time
     */
    public void setLeaseTime(final @NonNull Duration leaseTime) {
      this.leaseTime = leaseTime;
    }
  }

  /**
   * A peer given in the configuration, with its metadata, or with the URL where its metadata is published.
   */
  public static class StaticPeer implements ValidatableProperties {

    /**
     * The entity identifier of the peer.
     */
    private @Nullable String entityId;

    /**
     * The metadata of the peer, one entry per Entity Type.
     */
    private final @NonNull List<Metadata> metadata = new ArrayList<>();

    /**
     * The URL where the metadata of the registry's Entity Type is published, for example the discovery document of an
     * OpenID Provider. Its issuer must be the entity identifier.
     */
    private @Nullable URI metadataUri;

    /**
     * Checks the settings: a valid entity identifier, and either metadata or a metadata URL.
     *
     * @param property the full property that holds the peer
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      TrustedEntityProperties.validateEntityId(this.entityId, property + ".entity-id");
      if (this.metadata.isEmpty() == (this.metadataUri == null)) {
        throw new IllegalArgumentException("%s must have either metadata or metadata-uri".formatted(property));
      }
      for (int i = 0; i < this.metadata.size(); i++) {
        this.metadata.get(i).validate("%s.metadata[%d]".formatted(property, i));
      }
    }

    /**
     * Gets the entity identifier.
     *
     * @return the entity identifier, or {@code null} if not set
     */
    public @Nullable String getEntityId() {
      return this.entityId;
    }

    /**
     * Sets the entity identifier.
     *
     * @param entityId the entity identifier
     */
    public void setEntityId(final @Nullable String entityId) {
      this.entityId = entityId;
    }

    /**
     * Gets the metadata entries.
     *
     * @return the entries
     */
    public @NonNull List<Metadata> getMetadata() {
      return this.metadata;
    }

    /**
     * Gets the URL of the metadata.
     *
     * @return the URL, or {@code null} if the metadata is given
     */
    public @Nullable URI getMetadataUri() {
      return this.metadataUri;
    }

    /**
     * Sets the URL of the metadata.
     *
     * @param metadataUri the URL, or {@code null} if the metadata is given
     */
    public void setMetadataUri(final @Nullable URI metadataUri) {
      this.metadataUri = metadataUri;
    }
  }

  /**
   * The metadata of one Entity Type of a configured peer, as JSON or as a JSON file.
   */
  public static class Metadata implements ValidatableProperties {

    /**
     * The Entity Type, for example openid_provider.
     */
    private @Nullable String entityType;

    /**
     * The metadata as a JSON object.
     */
    private @Nullable String json;

    /**
     * A file with the metadata as a JSON object.
     */
    private @Nullable Resource jsonResource;

    /**
     * Checks the settings: an Entity Type, and exactly one of json and json-resource.
     *
     * @param property the full property that holds the metadata
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      requireText(this.entityType, property + ".entity-type");
      if ((this.json == null) == (this.jsonResource == null)) {
        throw new IllegalArgumentException("%s must have exactly one of json and json-resource".formatted(property));
      }
    }

    /**
     * Gets the Entity Type.
     *
     * @return the Entity Type, or {@code null} if not set
     */
    public @Nullable String getEntityType() {
      return this.entityType;
    }

    /**
     * Sets the Entity Type.
     *
     * @param entityType the Entity Type
     */
    public void setEntityType(final @Nullable String entityType) {
      this.entityType = entityType;
    }

    /**
     * Gets the metadata as JSON.
     *
     * @return the JSON, or {@code null} if not set
     */
    public @Nullable String getJson() {
      return this.json;
    }

    /**
     * Sets the metadata as JSON.
     *
     * @param json the JSON
     */
    public void setJson(final @Nullable String json) {
      this.json = json;
    }

    /**
     * Gets the file with the metadata.
     *
     * @return the file, or {@code null} if not set
     */
    public @Nullable Resource getJsonResource() {
      return this.jsonResource;
    }

    /**
     * Sets the file with the metadata.
     *
     * @param jsonResource the file
     */
    public void setJsonResource(final @Nullable Resource jsonResource) {
      this.jsonResource = jsonResource;
    }
  }

  /**
   * Checks that a value is given.
   *
   * @param value the value
   * @param property the property, for the message
   * @throws IllegalArgumentException if the value is not given
   */
  private static void requireText(final @Nullable String value, final @NonNull String property)
      throws IllegalArgumentException {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("%s is required".formatted(property));
    }
  }

}
