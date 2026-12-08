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
package se.swedenconnect.oidf.base.spring.autoconfigure;

import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.cache.InMemoryCacheStore;
import se.swedenconnect.oidf.base.client.AbstractFederationClientBuilder;
import se.swedenconnect.oidf.base.client.CacheSettings;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.ClientProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.EntityProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.PeersProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustProperties;
import se.swedenconnect.oidf.base.spring.cache.RedisCacheStore;
import se.swedenconnect.oidf.base.spring.monitor.RedisFederationServiceStateStore;
import se.swedenconnect.oidf.base.trust.TrustChainBuildOptions;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerJobs;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerSettings;
import se.swedenconnect.oidf.base.trust.peer.discovery.ListingPeerDiscovery;
import se.swedenconnect.oidf.base.trust.trustmark.LifetimeTrustMarkStatusPolicy;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkFetchPolicy;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Checks that the defaults written in the properties classes are those of the libraries, so that a change in a library
 * default is not missed.
 *
 * @author Martin Lindström
 */
class PropertiesDefaultsTest {

  @Test
  void defaultsAreThoseOfTheLibraries() {
    final OidfConfigurationProperties properties = new OidfConfigurationProperties();
    assertThat(properties.getClock().getAllowedSkew()).isEqualTo(ClockSettings.DEFAULT_CLOCK_SKEW);

    final ClientProperties client = properties.getClient();
    assertThat(client.getConnectTimeout()).isEqualTo(AbstractFederationClientBuilder.DEFAULT_CONNECT_TIMEOUT);
    assertThat(client.getReadTimeout()).isEqualTo(AbstractFederationClientBuilder.DEFAULT_READ_TIMEOUT);
    assertThat(client.getCache().getMaxEntries()).isEqualTo(InMemoryCacheStore.DEFAULT_MAX_ENTRIES);
    assertThat(client.getCache().getRedisKeyPrefix()).isEqualTo(RedisCacheStore.DEFAULT_KEY_PREFIX);
    assertThat(client.getCache().getDefaultTimeToLive()).isEqualTo(CacheSettings.DEFAULT_TIME_TO_LIVE);
    assertThat(client.getCache().getJwksTimeToLive()).isEqualTo(CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE);
    assertThat(client.getCache().getMetadataTimeToLive()).isEqualTo(CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE);
    assertThat(client.getCache().getRefreshFactor()).isEqualTo(CacheSettings.DEFAULT_REFRESH_FACTOR);
    assertThat(client.getCache().getRefreshPeriod()).isEqualTo(CacheSettings.DEFAULT_REFRESH_PERIOD);
    assertThat(client.getCache().getRetryDelay()).isEqualTo(CacheSettings.DEFAULT_RETRY_DELAY);

    final TrustProperties.Resolution resolution = properties.getTrust().getResolution();
    assertThat(resolution.getMaxRequests()).isEqualTo(TrustChainBuildOptions.DEFAULT_MAX_REQUESTS);
    assertThat(resolution.getTrustMarkStatus().getLifetimeLimit())
        .isEqualTo(LifetimeTrustMarkStatusPolicy.DEFAULT_LIFETIME_LIMIT);
    assertThat(resolution.getTrustMarkStatus().getMaxStatusAge())
        .isEqualTo(LifetimeTrustMarkStatusPolicy.DEFAULT_MAX_STATUS_AGE);
    assertThat(new TrustProperties.TrustMarkFetch().getWhenPresented())
        .isEqualTo(TrustMarkFetchPolicy.WhenPresented.KEEP);

    final PeersProperties.Registry registry = new PeersProperties.Registry();
    final PeersProperties.Settings settings = registry.getSettings();
    assertThat(settings.getExpiryThreshold()).isEqualTo(FederationPeerSettings.DEFAULT_EXPIRY_THRESHOLD);
    assertThat(settings.getRetryDelay()).isEqualTo(FederationPeerSettings.DEFAULT_RETRY_DELAY);
    assertThat(settings.getNotFoundTime()).isEqualTo(FederationPeerSettings.DEFAULT_NOT_FOUND_TIME);
    assertThat(settings.getMissingTrustMarkTime()).isEqualTo(FederationPeerSettings.DEFAULT_MISSING_TRUST_MARK_TIME);
    assertThat(settings.isKeepUntilExpiry()).isEqualTo(FederationPeerSettings.defaults().isKeepUntilExpiry());
    assertThat(settings.isResolveOnMiss()).isEqualTo(FederationPeerSettings.defaults().isResolveOnMiss());
    assertThat(registry.getJobs().getLeaseTime()).isEqualTo(FederationPeerJobs.DEFAULT_LEASE_TIME);
    final PeersProperties.Listing listing = new PeersProperties.Listing();
    assertThat(listing.getMaxEntities()).isEqualTo(ListingPeerDiscovery.DEFAULT_MAX_ENTITIES);
    assertThat(listing.getMaxRequests()).isEqualTo(ListingPeerDiscovery.DEFAULT_MAX_REQUESTS);

    assertThat(properties.getMonitor().getRedisKeyPrefix())
        .isEqualTo(RedisFederationServiceStateStore.DEFAULT_KEY_PREFIX);
    assertThat(properties.getMonitor().getTimeToLive())
        .isEqualTo(RedisFederationServiceStateStore.DEFAULT_TIME_TO_LIVE);

    final EntityProperties.EntityConfiguration entityConfiguration = new EntityProperties().getEntityConfiguration();
    assertThat(entityConfiguration.getLifetime()).isEqualTo(EntityConfigurationProvider.DEFAULT_LIFETIME);
    assertThat(entityConfiguration.getTrustMarkRetryInterval())
        .isEqualTo(EntityConfigurationProvider.DEFAULT_TRUST_MARK_RETRY_INTERVAL);
  }

}
