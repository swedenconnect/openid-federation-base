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
package se.swedenconnect.oidf.base.cache;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TestJwts;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.model.TestJwts.IM;
import static se.swedenconnect.oidf.base.model.TestJwts.LEAF;
import static se.swedenconnect.oidf.base.model.TestJwts.NOW;
import static se.swedenconnect.oidf.base.model.TestJwts.TA;
import static se.swedenconnect.oidf.base.model.TestJwts.TMI;
import static se.swedenconnect.oidf.base.model.TestJwts.TM_TYPE;

/**
 * Test cases for {@link FederationFetchCache}.
 *
 * @author Martin Lindström
 */
class FederationFetchCacheTest {

  private static final String KEY = LEAF + "/.well-known/openid-federation";

  private final ECKey key = TestJwts.key("key-1");

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final InMemoryCacheStore store = new InMemoryCacheStore(this.clockSettings);

  private final FederationFetchCache<EntityConfigurationJwt> entityConfigurations =
      FederationFetchCache.entityConfigurations(this.store, this.clockSettings);

  @Test
  void entityConfiguration() throws Exception {
    final EntityConfigurationJwt ec = this.createEntityConfiguration();
    this.entityConfigurations.put(KEY, ec, ec.getExpirationTime());

    final CachedValue<EntityConfigurationJwt> cached = this.entityConfigurations.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(Objects.requireNonNull(cached.value()).serialize()).isEqualTo(ec.serialize());
    assertThat(cached.value().getIssuer()).isEqualTo(new EntityID(LEAF));
    assertThat(cached.metadata()).isEqualTo(CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW));
    assertThat(this.stored(KEY).value()).isEqualTo(ec.serialize());
  }

  @Test
  void subordinateStatement() throws Exception {
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("jwks", TestJwts.jwks(this.key));
    final SubordinateStatementJwt ss =
        SubordinateStatementJwt.parse(TestJwts.sign("entity-statement+jwt", this.key, claims));
    this.assertRoundTrip(
        FederationFetchCache.subordinateStatements(this.store, this.clockSettings), ss, ss.serialize());
  }

  @Test
  void trustMark() throws Exception {
    final TrustMarkJwt trustMark = TrustMarkJwt.parse(this.createTrustMark());
    this.assertRoundTrip(FederationFetchCache.trustMarks(this.store, this.clockSettings), trustMark,
        trustMark.serialize());
  }

  @Test
  void trustMarkStatusResponse() throws Exception {
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.remove("sub");
    claims.remove("exp");
    claims.put("trust_mark", this.createTrustMark());
    claims.put("status", "active");
    final TrustMarkStatusResponseJwt response =
        TrustMarkStatusResponseJwt.parse(TestJwts.sign("trust-mark-status-response+jwt", this.key, claims));
    this.assertRoundTrip(FederationFetchCache.trustMarkStatusResponses(this.store, this.clockSettings), response,
        response.serialize());
  }

  @Test
  void resolveResponse() throws Exception {
    final String leafEc = TestJwts.sign("entity-statement+jwt", this.key, TestJwts.entityConfiguration(LEAF, this.key));
    final Map<String, Object> ssClaims = TestJwts.claims(TA, LEAF);
    ssClaims.put("jwks", TestJwts.jwks(this.key));
    final String ss = TestJwts.sign("entity-statement+jwt", this.key, ssClaims);
    final String taEc = TestJwts.sign("entity-statement+jwt", this.key, TestJwts.entityConfiguration(TA, this.key));
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "RP")));
    claims.put("trust_chain", List.of(leafEc, ss, taEc));
    final ResolveResponseJwt response =
        ResolveResponseJwt.parse(TestJwts.sign("resolve-response+jwt", this.key, claims));
    this.assertRoundTrip(FederationFetchCache.resolveResponses(this.store, this.clockSettings), response,
        response.serialize());
  }

  @Test
  void entityIdList() {
    final List<EntityID> entityIds = List.of(new EntityID(LEAF), new EntityID(IM));
    assertThat(this.assertRoundTrip(FederationFetchCache.entityIdLists(this.store, this.clockSettings), entityIds,
        "[\"%s\",\"%s\"]".formatted(LEAF, IM)).value()).isEqualTo(entityIds);
    final FederationFetchCache<List<EntityID>> cache =
        FederationFetchCache.entityIdLists(this.store, this.clockSettings);
    cache.put("empty", List.of(), NOW.plusSeconds(60));
    assertThat(this.cached(cache, "empty").value()).isEqualTo(List.of());
  }

  @Test
  void entityIdListThatCannotBeParsedIsMissing() {
    final FederationFetchCache<List<EntityID>> cache =
        FederationFetchCache.entityIdLists(this.store, this.clockSettings);
    for (final String value : List.of("{}", "[1]", "[\"http://rp.example.com\"]")) {
      this.store.put("k", new CacheEntry(value, CacheEntryMetadata.fetched(NOW.plusSeconds(60), NOW)));
      assertThat(cache.get("k")).isNull();
      assertThat(this.store.get("k")).isNotNull();
    }
  }

  @Test
  void valueThatCannotBeParsedIsMissingButKept() throws Exception {
    final FederationFetchCache<TrustMarkJwt> trustMarks =
        FederationFetchCache.trustMarks(this.store, this.clockSettings);
    trustMarks.put(KEY, TrustMarkJwt.parse(this.createTrustMark()), NOW.plusSeconds(60));
    assertThat(this.entityConfigurations.get(KEY)).isNull();
    assertThat(trustMarks.get(KEY)).isNotNull();

    trustMarks.recordError(KEY, FetchError.timeout("Timed out"), Duration.ofSeconds(30));
    final CachedValue<EntityConfigurationJwt> cached = this.entityConfigurations.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(cached.value()).isNull();
    assertThat(cached.metadata().isWaitingToRetry(NOW)).isTrue();
  }

  @Test
  void parsedValueIsReused() throws Exception {
    final EntityConfigurationJwt ec = this.createEntityConfiguration();
    this.entityConfigurations.put(KEY, ec, NOW.plusSeconds(60));
    assertThat(this.cached(this.entityConfigurations, KEY).value()).isSameAs(ec);

    final CacheEntry stored = this.stored(KEY);
    this.store.put(KEY, new CacheEntry(stored.value(), stored.metadata()));
    final EntityConfigurationJwt parsed = this.cached(this.entityConfigurations, KEY).value();
    assertThat(parsed).isNotSameAs(ec);
    assertThat(this.cached(this.entityConfigurations, KEY).value()).isSameAs(parsed);
  }

  @Test
  void expiredValueIsNotReturned() throws Exception {
    final EntityConfigurationJwt ec = this.createEntityConfiguration();
    this.entityConfigurations.put(KEY, ec, NOW.plusSeconds(60));
    this.clock.advance(Duration.ofSeconds(59));
    assertThat(this.entityConfigurations.get(KEY)).isNotNull();
    this.clock.advance(Duration.ofSeconds(1));
    assertThat(this.entityConfigurations.get(KEY)).isNull();
  }

  @Test
  void expiredValueIsNotReturnedFromStoreThatKeepsIt() throws Exception {
    final CacheStore keepingStore = new CacheStore() {
      private @Nullable CacheEntry entry;

      @Override
      public @Nullable CacheEntry get(final @NonNull String key) {
        return this.entry;
      }

      @Override
      public void put(final @NonNull String key, final @NonNull CacheEntry entry) {
        this.entry = entry;
      }

      @Override
      public void remove(final @NonNull String key) {
        this.entry = null;
      }
    };
    final FederationFetchCache<EntityConfigurationJwt> cache =
        FederationFetchCache.entityConfigurations(keepingStore, this.clockSettings);
    cache.put(KEY, this.createEntityConfiguration(), NOW.plusSeconds(60));
    this.clock.advance(Duration.ofSeconds(60));
    assertThat(cache.get(KEY)).isNull();
    assertThat(keepingStore.get(KEY)).isNull();
  }

  @Test
  void expiredValueIsNotStored() throws Exception {
    final EntityConfigurationJwt ec = this.createEntityConfiguration();
    this.entityConfigurations.put(KEY, ec, NOW.plusSeconds(60));
    this.entityConfigurations.put(KEY, ec, NOW);
    assertThat(this.store.get(KEY)).isNull();
    this.entityConfigurations.put(KEY, ec, NOW.minusSeconds(1));
    assertThat(this.store.get(KEY)).isNull();
  }

  @Test
  void recordErrorWithValidValue() throws Exception {
    final EntityConfigurationJwt ec = this.createEntityConfiguration();
    this.entityConfigurations.put(KEY, ec, NOW.plusSeconds(3600));
    this.clock.advance(Duration.ofSeconds(10));
    final FetchError error = FetchError.httpStatus(503, "Unavailable");
    this.entityConfigurations.recordError(KEY, error, Duration.ofSeconds(30));

    final CachedValue<EntityConfigurationJwt> cached = this.entityConfigurations.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(cached.value()).isSameAs(ec);
    assertThat(cached.metadata()).isEqualTo(new CacheEntryMetadata(NOW.plusSeconds(3600), NOW,
        new CacheEntryMetadata.LastError(error, NOW.plusSeconds(10), NOW.plusSeconds(40))));
    assertThat(cached.metadata().isWaitingToRetry(this.clock.instant())).isTrue();

    this.clock.advance(Duration.ofSeconds(30));
    assertThat(this.cached(this.entityConfigurations, KEY).metadata().isWaitingToRetry(this.clock.instant()))
        .isFalse();

    this.entityConfigurations.put(KEY, ec, NOW.plusSeconds(3600));
    assertThat(this.cached(this.entityConfigurations, KEY).metadata())
        .isEqualTo(CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW.plusSeconds(40)));
  }

  @Test
  void recordErrorWithoutValue() {
    final FetchError error = FetchError.connectionError("Connection refused");
    this.entityConfigurations.recordError(KEY, error, Duration.ofSeconds(30));

    final CachedValue<EntityConfigurationJwt> cached = this.entityConfigurations.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(cached.value()).isNull();
    assertThat(cached.metadata()).isEqualTo(
        CacheEntryMetadata.failed(new CacheEntryMetadata.LastError(error, NOW, NOW.plusSeconds(30))));

    this.clock.advance(Duration.ofSeconds(30));
    assertThat(this.entityConfigurations.get(KEY)).isNull();
    assertThat(this.store.get(KEY)).isNull();
  }

  @Test
  void recordErrorAfterValueHasExpired() throws Exception {
    this.entityConfigurations.put(KEY, this.createEntityConfiguration(), NOW.plusSeconds(60));
    final FetchError error = FetchError.timeout("Timed out");
    this.clock.advance(Duration.ofSeconds(50));
    this.entityConfigurations.recordError(KEY, error, Duration.ofSeconds(30));
    this.clock.advance(Duration.ofSeconds(10));
    final CachedValue<EntityConfigurationJwt> cached = this.entityConfigurations.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(cached.value()).isNull();

    this.entityConfigurations.recordError(KEY, error, Duration.ofSeconds(30));
    assertThat(this.stored(KEY).value()).isNull();
  }

  @Test
  void retryDelayMustBePositive() {
    assertThatThrownBy(() -> this.entityConfigurations.recordError(KEY, FetchError.timeout("t"), Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void remove() throws Exception {
    this.entityConfigurations.put(KEY, this.createEntityConfiguration(), NOW.plusSeconds(60));
    this.entityConfigurations.remove(KEY);
    assertThat(this.entityConfigurations.get(KEY)).isNull();
  }

  private <T> CachedValue<T> assertRoundTrip(final FederationFetchCache<T> cache, final T value, final String stored) {
    final String key = "https://example.com/" + value.getClass().getSimpleName();
    cache.put(key, value, NOW.plusSeconds(60));
    assertThat(this.stored(key).value()).isEqualTo(stored);
    final CachedValue<T> cached = cache.get(key);
    assertThat(cached).isNotNull();
    assertThat(cached.metadata()).isEqualTo(CacheEntryMetadata.fetched(NOW.plusSeconds(60), NOW));
    return cached;
  }

  private <T> CachedValue<T> cached(final FederationFetchCache<T> cache, final String key) {
    final CachedValue<T> cached = cache.get(key);
    assertThat(cached).isNotNull();
    return Objects.requireNonNull(cached);
  }

  private CacheEntry stored(final String key) {
    final CacheEntry entry = this.store.get(key);
    assertThat(entry).isNotNull();
    return Objects.requireNonNull(entry);
  }

  private EntityConfigurationJwt createEntityConfiguration() throws Exception {
    return EntityConfigurationJwt.parse(
        TestJwts.sign("entity-statement+jwt", this.key, TestJwts.entityConfiguration(LEAF, this.key)));
  }

  private String createTrustMark() {
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.put("trust_mark_type", TM_TYPE);
    return TestJwts.sign("trust-mark+jwt", this.key, claims);
  }

}
