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
package se.swedenconnect.oidf.base.client;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.cache.CacheEntry;
import se.swedenconnect.oidf.base.cache.CacheEntryMetadata;
import se.swedenconnect.oidf.base.cache.InMemoryCacheStore;
import se.swedenconnect.oidf.base.cache.MutableClock;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TestJwts;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkStatus;

import java.net.ConnectException;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static se.swedenconnect.oidf.base.model.TestJwts.IM;
import static se.swedenconnect.oidf.base.model.TestJwts.LEAF;
import static se.swedenconnect.oidf.base.model.TestJwts.NOW;
import static se.swedenconnect.oidf.base.model.TestJwts.TMI;
import static se.swedenconnect.oidf.base.model.TestJwts.TM_TYPE;

/**
 * Test cases for the caching in {@link AbstractFederationClient}, with a mocked HTTP layer and a clock that is moved
 * forward.
 *
 * @author Martin Lindström
 */
class FederationClientCachingTest {

  private static final EntityID LEAF_ID = new EntityID(LEAF);

  private static final URI LEAF_EC = URI.create(LEAF + "/.well-known/openid-federation");

  private static final URI LIST = URI.create(IM + "/list");

  private final ECKey key = TestJwts.key("key-1");

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final InMemoryCacheStore store = new InMemoryCacheStore(this.clockSettings);

  private final StubFederationClient client = new StubFederationClient(this.settings());

  @Test
  void noCachingWithoutSettings() throws Exception {
    final StubFederationClient noCache = new StubFederationClient(CacheSettings.none());
    noCache.respond(LEAF_EC, this.entityConfiguration(NOW));
    noCache.entityConfiguration(LEAF_ID);
    noCache.entityConfiguration(LEAF_ID);
    assertThat(noCache.calls(LEAF_EC)).isEqualTo(2);
    assertThatThrownBy(() -> noCache.withCacheMode(CacheMode.USE_CACHE)).isInstanceOf(IllegalStateException.class);
    assertThat(noCache.withCacheMode(CacheMode.NO_CACHE)).isNotNull();
  }

  @Test
  void useCache() throws Exception {
    final String ec = this.entityConfiguration(NOW);
    this.client.respond(LEAF_EC, ec);
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    this.clock.advance(Duration.ofMinutes(10));
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(1);

    this.client.withCacheMode(CacheMode.NO_CACHE).entityConfiguration(LEAF_ID);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(2);
  }

  @Test
  void refreshAfterHalfTheLifetimeFromIat() throws Exception {
    // Issued 20 minutes before the fetch, valid 1 hour: refreshed 30 minutes after iat
    final String first = this.entityConfiguration(NOW.minusSeconds(1200));
    this.client.respond(LEAF_EC, first);
    this.client.entityConfiguration(LEAF_ID);

    this.clock.advance(Duration.ofSeconds(599));
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(first);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(1);

    final String second = this.entityConfiguration(NOW.plusSeconds(600));
    this.client.respond(LEAF_EC, second);
    this.clock.advance(Duration.ofSeconds(1));
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(second);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(2);
  }

  @Test
  void lateFetchedStatementIsNotRefreshedBeforeRetryDelay() throws Exception {
    // Issued 50 minutes before the fetch: the refresh time has already passed
    this.client.respond(LEAF_EC, this.entityConfiguration(NOW.minusSeconds(3000)));
    this.client.entityConfiguration(LEAF_ID);
    this.clock.advance(Duration.ofSeconds(59));
    this.client.entityConfiguration(LEAF_ID);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(1);
    this.clock.advance(Duration.ofSeconds(1));
    this.client.entityConfiguration(LEAF_ID);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(2);
  }

  @Test
  void failedRefreshUsesCachedValueAndWaitsForRetry() throws Exception {
    final String ec = this.entityConfiguration(NOW);
    this.client.respond(LEAF_EC, ec);
    this.client.entityConfiguration(LEAF_ID);

    this.clock.advance(Duration.ofMinutes(30));
    this.client.respond(LEAF_EC, new ConnectException("Connection refused"));
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(2);
    final CacheEntry entry = Objects.requireNonNull(this.store.get(LEAF_EC.toString()));
    assertThat(entry.value()).isEqualTo(ec);
    assertThat(Objects.requireNonNull(entry.metadata().lastError()).error().type())
        .isEqualTo(FetchError.Type.CONNECTION_ERROR);

    this.clock.advance(Duration.ofSeconds(59));
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(2);

    this.clock.advance(Duration.ofSeconds(1));
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(3);
  }

  @Test
  void failedFetchWithoutValueIsNotRepeatedBeforeRetry() throws Exception {
    this.client.respond(LEAF_EC, new ConnectException("Connection refused"));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.CONNECTION_ERROR);
    this.clock.advance(Duration.ofSeconds(30));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.CONNECTION_ERROR);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(1);

    this.clock.advance(Duration.ofSeconds(30));
    this.client.respond(LEAF_EC, this.entityConfiguration(this.clock.instant()));
    assertThat(this.client.entityConfiguration(LEAF_ID)).isNotNull();
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(2);
  }

  @Test
  void expiredValueIsNotUsed() throws Exception {
    this.client.respond(LEAF_EC, this.entityConfiguration(NOW));
    this.client.entityConfiguration(LEAF_ID);
    this.clock.advance(Duration.ofHours(1));
    this.client.respond(LEAF_EC, new ConnectException("Connection refused"));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.CONNECTION_ERROR);
    this.assertError(() -> this.client.withCacheMode(CacheMode.REFRESH_WITH_FALLBACK).entityConfiguration(LEAF_ID),
        FetchError.Type.CONNECTION_ERROR);
  }

  @Test
  void refresh() throws Exception {
    final String ec = this.entityConfiguration(NOW);
    this.client.respond(LEAF_EC, ec);
    this.client.entityConfiguration(LEAF_ID);
    final FederationClient refresh = this.client.withCacheMode(CacheMode.REFRESH);
    refresh.entityConfiguration(LEAF_ID);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(2);

    this.client.respond(LEAF_EC, new ConnectException("Connection refused"));
    this.assertError(() -> refresh.entityConfiguration(LEAF_ID), FetchError.Type.CONNECTION_ERROR);
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(3);
  }

  @Test
  void refreshWithFallback() throws Exception {
    final FederationClient fallback = this.client.withCacheMode(CacheMode.REFRESH_WITH_FALLBACK);
    this.client.respond(LEAF_EC, new ConnectException("Connection refused"));
    this.assertError(() -> fallback.entityConfiguration(LEAF_ID), FetchError.Type.CONNECTION_ERROR);

    final String ec = this.entityConfiguration(NOW);
    this.client.respond(LEAF_EC, ec);
    assertThat(fallback.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    this.client.respond(LEAF_EC, new ConnectException("Connection refused"));
    assertThat(fallback.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(3);
    assertThat(Objects.requireNonNull(this.store.get(LEAF_EC.toString())).metadata().lastError()).isNotNull();
    assertThat(fallback.withCacheMode(CacheMode.NO_CACHE)).isNotNull();
  }

  @Test
  void modesPerEndpoint() throws Exception {
    final Map<FederationEndpoint, CacheMode> modes = new EnumMap<>(FederationEndpoint.class);
    modes.put(FederationEndpoint.ENTITY_CONFIGURATION, CacheMode.USE_CACHE);
    final StubFederationClient partly = new StubFederationClient(new CacheSettings(this.store,
        modes, CacheSettings.DEFAULT_TIME_TO_LIVE, CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE,
        CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE, 0.5, CacheSettings.DEFAULT_REFRESH_PERIOD,
        CacheSettings.DEFAULT_RETRY_DELAY, this.clockSettings));
    partly.respond(LEAF_EC, this.entityConfiguration(NOW));
    partly.respond(LIST, "[]");
    partly.entityConfiguration(LEAF_ID);
    partly.entityConfiguration(LEAF_ID);
    partly.subordinateListing(LIST);
    partly.subordinateListing(LIST);
    assertThat(partly.calls(LEAF_EC)).isEqualTo(1);
    assertThat(partly.calls(LIST)).isEqualTo(2);
  }

  @Test
  void listingIsKeptForConfiguredTime() throws Exception {
    this.client.respond(LIST, "[\"%s\"]".formatted(LEAF));
    assertThat(this.client.subordinateListing(LIST)).containsExactly(LEAF_ID);
    this.clock.advance(Duration.ofMinutes(4));
    this.client.subordinateListing(LIST);
    assertThat(this.client.calls(LIST)).isEqualTo(1);
    this.clock.advance(Duration.ofMinutes(1));
    this.client.subordinateListing(LIST);
    assertThat(this.client.calls(LIST)).isEqualTo(2);
    assertThat(Objects.requireNonNull(this.store.get(LIST.toString())).metadata().valueExpirationTime())
        .isEqualTo(NOW.plus(Duration.ofMinutes(15)));
  }

  @Test
  void historicalKeysAreKeptForDefaultTime() throws Exception {
    final URI endpoint = URI.create(IM + "/historical");
    this.client.respond(endpoint, "application/jwk-set+jwt",
        TestJwts.sign("jwk-set+jwt", this.key, TestJwts.historicalKeys(IM)));
    this.client.historicalKeys(endpoint);
    this.clock.advance(Duration.ofMinutes(4));
    this.client.historicalKeys(endpoint);
    assertThat(this.client.calls(endpoint)).isEqualTo(1);
    this.clock.advance(Duration.ofMinutes(1));
    this.client.historicalKeys(endpoint);
    assertThat(this.client.calls(endpoint)).isEqualTo(2);
    assertThat(Objects.requireNonNull(this.store.get(endpoint.toString())).metadata().valueExpirationTime())
        .isEqualTo(NOW.plus(Duration.ofMinutes(15)));
    this.client.withCacheMode(CacheMode.REFRESH).historicalKeys(endpoint);
    assertThat(this.client.calls(endpoint)).isEqualTo(3);
  }

  @Test
  void trustMarkWithoutExpIsRefreshedAfterRefreshPeriod() throws Exception {
    final URI endpoint = URI.create(TMI + "/tm");
    final URI uri = URI.create(TMI + "/tm?trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified"
        + "&sub=https%3A%2F%2Frp.example.com");
    this.client.respond(uri, "application/trust-mark+jwt", this.trustMark(false));
    this.client.trustMark(endpoint, TM_TYPE, LEAF_ID);
    assertThat(Objects.requireNonNull(this.store.get(uri.toString())).metadata().expirationTime()).isNull();

    this.clock.advance(Duration.ofDays(1).minusSeconds(1));
    this.client.trustMark(endpoint, TM_TYPE, LEAF_ID);
    assertThat(this.client.calls(uri)).isEqualTo(1);
    this.clock.advance(Duration.ofSeconds(1));
    this.client.respond(uri, new ConnectException("Connection refused"));
    assertThat(this.client.trustMark(endpoint, TM_TYPE, LEAF_ID)).isNotNull();
    assertThat(this.client.calls(uri)).isEqualTo(2);
  }

  @Test
  void trustMarkStatusIsCachedPerSubjectAndType() throws Exception {
    final URI endpoint = URI.create(TMI + "/status");
    final TrustMarkJwt first = TrustMarkJwt.parse(this.trustMark(true));
    this.client.respond(endpoint, "application/trust-mark-status-response+jwt", this.status(first, null));
    assertThat(this.client.trustMarkStatus(endpoint, first).getStatus()).isEqualTo(TrustMarkStatus.ACTIVE);
    this.client.trustMarkStatus(endpoint, first);
    assertThat(this.client.calls(endpoint)).isEqualTo(1);
    final String key = TMI + "/status?sub=https%3A%2F%2Frp.example.com"
        + "&trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified";
    assertThat(Objects.requireNonNull(this.store.get(key)).metadata().valueExpirationTime())
        .isEqualTo(NOW.plus(CacheSettings.DEFAULT_TIME_TO_LIVE));

    // A new trust mark of the same type replaces the entry
    this.clock.advance(Duration.ofSeconds(10));
    final TrustMarkJwt second = TrustMarkJwt.parse(this.trustMark(true));
    assertThat(second.serialize()).isNotEqualTo(first.serialize());
    this.client.respond(endpoint, "application/trust-mark-status-response+jwt",
        this.status(second, NOW.plusSeconds(7200)));
    this.client.trustMarkStatus(endpoint, second);
    assertThat(this.client.calls(endpoint)).isEqualTo(2);
    assertThat(Objects.requireNonNull(this.store.get(key)).metadata().valueExpirationTime())
        .isEqualTo(NOW.plusSeconds(7200));
  }

  @Test
  void entityConfigurationOfAnotherEntityIsNotTakenFromCache() throws Exception {
    final URI location = URI.create(IM + "/hosted");
    this.client.respond(location, this.entityConfiguration(NOW));
    this.client.entityConfiguration(LEAF_ID, location.toString());
    this.assertError(() -> this.client.entityConfiguration(new EntityID(IM), location.toString()),
        FetchError.Type.INVALID_RESPONSE);
    assertThat(this.client.calls(location)).isEqualTo(2);
  }

  @Test
  void responseThatDoesNotMatchIsNotCached() throws Exception {
    final URI fetch = URI.create(IM + "/fetch?sub=https%3A%2F%2Frp.example.com");
    this.client.respond(fetch, this.subordinateStatement(TMI));
    this.assertError(() -> this.client.fetch(URI.create(IM + "/fetch"), LEAF_ID), FetchError.Type.INVALID_RESPONSE);
    assertThat(Objects.requireNonNull(this.store.get(fetch.toString())).value()).isNull();

    this.client.respond(fetch, this.subordinateStatement(LEAF));
    this.clock.advance(CacheSettings.DEFAULT_RETRY_DELAY);
    assertThat(this.client.fetch(URI.create(IM + "/fetch"), LEAF_ID).getSubject()).isEqualTo(LEAF_ID);
    assertThat(this.client.calls(fetch)).isEqualTo(2);
  }

  @Test
  void cachedValueThatDoesNotMatchIsNotUsed() throws Exception {
    final URI endpoint = URI.create(TMI + "/tm");
    final URI tm = URI.create(TMI + "/tm?trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified"
        + "&sub=https%3A%2F%2Frp.example.com");
    this.store.put(tm.toString(), new CacheEntry(this.trustMark(IM, TM_TYPE),
        CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW)));
    this.client.respond(tm, "application/trust-mark+jwt", this.trustMark(LEAF, TM_TYPE));
    assertThat(this.client.trustMark(endpoint, TM_TYPE, LEAF_ID).getSubject()).isEqualTo(LEAF_ID);

    this.store.put(tm.toString(), new CacheEntry(this.trustMark(LEAF, "https://ta.example.com/tm/other"),
        CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW)));
    assertThat(this.client.trustMark(endpoint, TM_TYPE, LEAF_ID).getTrustMarkType()).isEqualTo(TM_TYPE);
    assertThat(this.client.calls(tm)).isEqualTo(2);

    final URI fetch = URI.create(IM + "/fetch?sub=https%3A%2F%2Frp.example.com");
    this.store.put(fetch.toString(), new CacheEntry(this.subordinateStatement(TMI),
        CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW)));
    this.client.respond(fetch, this.subordinateStatement(LEAF));
    assertThat(this.client.fetch(URI.create(IM + "/fetch"), LEAF_ID).getSubject()).isEqualTo(LEAF_ID);
    assertThat(this.client.calls(fetch)).isEqualTo(1);
  }

  @Test
  void dataUrlIsNotCached() throws Exception {
    this.client.entityConfiguration(LEAF_ID,
        "data:application/entity-statement+jwt," + this.entityConfiguration(NOW));
    assertThat(this.store.size()).isZero();
  }

  @Test
  void simultaneousRequestsShareOneFetch() throws Exception {
    final CountDownLatch started = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    this.client.respond(LEAF_EC, this.entityConfiguration(NOW));
    this.client.blockOn(started, release);
    try (final ExecutorService executor = Executors.newFixedThreadPool(5)) {
      final List<Future<EntityConfigurationJwt>> results = new ArrayList<>();
      results.add(executor.submit(() -> this.client.entityConfiguration(LEAF_ID)));
      assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
      for (int i = 0; i < 4; i++) {
        results.add(executor.submit(() -> this.client.withCacheMode(CacheMode.REFRESH).entityConfiguration(LEAF_ID)));
      }
      Thread.sleep(200);
      release.countDown();
      for (final Future<EntityConfigurationJwt> result : results) {
        assertThat(result.get(5, TimeUnit.SECONDS)).isNotNull();
      }
    }
    assertThat(this.client.calls(LEAF_EC)).isEqualTo(1);
  }

  @Test
  void builderRequiresStoreForCaching() {
    assertThatThrownBy(() -> HttpClientFederationClient.builder().cacheMode(CacheMode.USE_CACHE).build())
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> HttpClientFederationClient.builder()
        .cacheMode(FederationEndpoint.RESOLVE, CacheMode.REFRESH).build())
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> HttpClientFederationClient.builder().cacheStore(this.store).refreshFactor(0).build())
        .isInstanceOf(IllegalStateException.class);
    assertThat(HttpClientFederationClient.builder().cacheMode(CacheMode.NO_CACHE).build()).isNotNull();
    assertThat(HttpClientFederationClient.builder().build().withCacheMode(CacheMode.NO_CACHE)).isNotNull();
    assertThatThrownBy(() -> HttpClientFederationClient.builder().build().withCacheMode(CacheMode.REFRESH))
        .isInstanceOf(IllegalStateException.class);
  }

  @Test
  void builderUsesCacheWhenStoreIsGiven() {
    final HttpClientFederationClient cached = HttpClientFederationClient.builder()
        .cacheStore(this.store)
        .clockSettings(this.clockSettings)
        .cacheMode(FederationEndpoint.RESOLVE, CacheMode.NO_CACHE)
        .defaultTimeToLive(Duration.ofMinutes(5))
        .jwksTimeToLive(Duration.ofHours(6))
        .metadataTimeToLive(Duration.ofHours(12))
        .refreshFactor(0.75)
        .refreshPeriod(Duration.ofHours(12))
        .retryDelay(Duration.ofSeconds(30))
        .build();
    assertThat(cached.withCacheMode(CacheMode.REFRESH)).isNotNull();
  }

  @Test
  void jwksAreCachedForTheJwksTimeToLive() throws Exception {
    final URI jwksUri = URI.create(LEAF + "/jwks.json");
    this.client.respond(jwksUri, "application/jwk-set+json", new JWKSet(this.key.toPublicJWK()).toString());
    assertThat(this.client.jwks(jwksUri).getKeyByKeyId("key-1")).isNotNull();

    this.clock.advance(Duration.ofHours(11));
    this.client.jwks(jwksUri);
    assertThat(this.client.calls(jwksUri)).isEqualTo(1);
    this.clock.advance(Duration.ofHours(1));
    this.client.jwks(jwksUri);
    assertThat(this.client.calls(jwksUri)).isEqualTo(2);

    this.client.jwks(jwksUri, CacheMode.REFRESH);
    ((JwksFetcher) this.client.withCacheMode(CacheMode.REFRESH)).jwks(jwksUri);
    assertThat(this.client.calls(jwksUri)).isEqualTo(4);

    final URI privateUri = URI.create(LEAF + "/private.json");
    this.client.respond(privateUri, "application/json", new JWKSet(this.key).toString(false));
    this.assertError(() -> this.client.jwks(privateUri), FetchError.Type.INVALID_RESPONSE);
    final URI notJwks = URI.create(LEAF + "/not.json");
    this.client.respond(notJwks, "application/json", "{\"keys\": 1}");
    this.assertError(() -> this.client.jwks(notJwks), FetchError.Type.INVALID_RESPONSE);
    assertThatThrownBy(() -> this.client.jwks(URI.create("http://rp.example.com/jwks.json")))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void metadataIsCachedForTheMetadataTimeToLive() throws Exception {
    final URI uri = URI.create(LEAF + "/.well-known/openid-configuration");
    this.client.respond(uri, "application/json", "{\"issuer\": \"" + LEAF + "\", \"scopes_supported\": [\"openid\"]}");
    final Map<String, Object> metadata = this.client.metadata(uri);
    assertThat(metadata).containsEntry("issuer", LEAF).containsKey("scopes_supported");
    assertThatThrownBy(() -> metadata.put("issuer", "other")).isInstanceOf(UnsupportedOperationException.class);

    this.clock.advance(Duration.ofHours(11));
    assertThat(this.client.metadata(uri)).containsEntry("issuer", LEAF);
    assertThat(this.client.calls(uri)).isEqualTo(1);
    this.clock.advance(Duration.ofHours(1));
    this.client.metadata(uri);
    assertThat(this.client.calls(uri)).isEqualTo(2);

    this.client.metadata(uri, CacheMode.REFRESH);
    ((MetadataFetcher) this.client.withCacheMode(CacheMode.REFRESH)).metadata(uri);
    assertThat(this.client.calls(uri)).isEqualTo(4);

    final URI array = URI.create(LEAF + "/array.json");
    this.client.respond(array, "application/json", "[]");
    this.assertError(() -> this.client.metadata(array), FetchError.Type.INVALID_RESPONSE);
    final URI empty = URI.create(LEAF + "/empty.json");
    this.client.respond(empty, "application/json", " ");
    this.assertError(() -> this.client.metadata(empty), FetchError.Type.INVALID_RESPONSE);
    assertThatThrownBy(() -> this.client.metadata(URI.create("http://op.example.com/.well-known/openid-configuration")))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void signedJwksAreCachedUntilExpOrTheJwksTimeToLive() throws Exception {
    final URI shortLived = URI.create(LEAF + "/short.jose");
    this.client.respond(shortLived, "application/jwk-set+jwt", this.signedJwks(Duration.ofHours(2)));
    assertThat(this.client.signedJwks(shortLived).getSubject()).isEqualTo(LEAF_ID);
    this.clock.advance(Duration.ofMinutes(59));
    this.client.signedJwks(shortLived);
    assertThat(this.client.calls(shortLived)).isEqualTo(1);
    this.clock.advance(Duration.ofMinutes(1));
    this.client.signedJwks(shortLived);
    assertThat(this.client.calls(shortLived)).isEqualTo(2);

    final URI longLived = URI.create(LEAF + "/long.jose");
    this.client.respond(longLived, "application/jwk-set+jwt", this.signedJwks(Duration.ofDays(10)));
    this.client.signedJwks(longLived);
    this.clock.advance(Duration.ofHours(11));
    this.client.signedJwks(longLived);
    assertThat(this.client.calls(longLived)).isEqualTo(1);
    this.clock.advance(Duration.ofHours(1));
    this.client.signedJwks(longLived);
    assertThat(this.client.calls(longLived)).isEqualTo(2);

    ((JwksFetcher) this.client.withCacheMode(CacheMode.REFRESH)).signedJwks(longLived);
    assertThat(this.client.calls(longLived)).isEqualTo(3);
  }

  private String signedJwks(final Duration lifetime) {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", LEAF);
    claims.put("sub", LEAF);
    claims.put("iat", this.clock.instant().getEpochSecond());
    claims.put("exp", this.clock.instant().plus(lifetime).getEpochSecond());
    claims.put("keys", new JWKSet(TestJwts.key("rp-1").toPublicJWK()).toJSONObject().get("keys"));
    return TestJwts.sign("jwk-set+jwt", this.key, claims);
  }

  private CacheSettings settings() {
    final Map<FederationEndpoint, CacheMode> modes = new EnumMap<>(FederationEndpoint.class);
    for (final FederationEndpoint endpoint : FederationEndpoint.values()) {
      modes.put(endpoint, CacheMode.USE_CACHE);
    }
    return new CacheSettings(this.store, modes, CacheSettings.DEFAULT_TIME_TO_LIVE,
        CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE, CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE,
        CacheSettings.DEFAULT_REFRESH_FACTOR, CacheSettings.DEFAULT_REFRESH_PERIOD, CacheSettings.DEFAULT_RETRY_DELAY,
        this.clockSettings);
  }

  private void assertError(final org.junit.jupiter.api.function.Executable call, final FetchError.Type type) {
    final FederationFetchException e = catchThrowableOfType(FederationFetchException.class, call::execute);
    assertThat(e).isNotNull();
    assertThat(e.getError().type()).isEqualTo(type);
  }

  /**
   * Gives an Entity Configuration of the leaf, valid for one hour from its iat.
   */
  private String entityConfiguration(final Instant iat) {
    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
    claims.put("iat", iat.getEpochSecond());
    claims.put("exp", iat.plusSeconds(3600).getEpochSecond());
    return TestJwts.sign("entity-statement+jwt", this.key, claims);
  }

  private String trustMark(final boolean withExp) {
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.put("iat", this.clock.instant().getEpochSecond());
    if (!withExp) {
      claims.remove("exp");
    }
    claims.put("trust_mark_type", TM_TYPE);
    return TestJwts.sign("trust-mark+jwt", this.key, claims);
  }

  private String status(final TrustMarkJwt trustMark, final Instant exp) {
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.remove("sub");
    claims.remove("exp");
    if (exp != null) {
      claims.put("exp", exp.getEpochSecond());
    }
    claims.put("trust_mark", trustMark.serialize());
    claims.put("status", "active");
    return TestJwts.sign("trust-mark-status-response+jwt", this.key, claims);
  }

  private String subordinateStatement(final String subject) {
    final Map<String, Object> claims = TestJwts.claims(IM, subject);
    claims.put("jwks", TestJwts.jwks(this.key));
    return TestJwts.sign("entity-statement+jwt", this.key, claims);
  }

  private String trustMark(final String subject, final String type) {
    final Map<String, Object> claims = TestJwts.claims(TMI, subject);
    claims.put("trust_mark_type", type);
    return TestJwts.sign("trust-mark+jwt", this.key, claims);
  }

}
