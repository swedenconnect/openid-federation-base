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
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mockito;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.cache.InMemoryCacheStore;
import se.swedenconnect.oidf.base.cache.MutableClock;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.HistoricalKeysJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TestJwts;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.net.URI;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.verify;
import static se.swedenconnect.oidf.base.model.TestJwts.IM;
import static se.swedenconnect.oidf.base.model.TestJwts.LEAF;
import static se.swedenconnect.oidf.base.model.TestJwts.NOW;
import static se.swedenconnect.oidf.base.model.TestJwts.TA;
import static se.swedenconnect.oidf.base.model.TestJwts.TMI;
import static se.swedenconnect.oidf.base.model.TestJwts.TM_TYPE;

/**
 * Test cases for the shortcut methods of {@link FederationClient}, as overridden by {@link AbstractFederationClient},
 * and for the default methods of the interface.
 *
 * @author Martin Lindström
 */
class FederationClientShortcutsTest {

  private static final EntityID LEAF_ID = new EntityID(LEAF);

  private static final EntityID IM_ID = new EntityID(IM);

  private static final EntityID TMI_ID = new EntityID(TMI);

  private static final URI IM_EC = URI.create(IM + "/.well-known/openid-federation");

  private static final URI TMI_EC = URI.create(TMI + "/.well-known/openid-federation");

  private static final URI FETCH = URI.create(IM + "/fetch?sub=https%3A%2F%2Frp.example.com");

  private final ECKey key = TestJwts.key("key-1");

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final StubFederationClient client = new StubFederationClient(CacheSettings.none());

  @Test
  void fetch() throws Exception {
    this.client.respond(IM_EC, this.entityConfiguration(IM, Map.of("federation_fetch_endpoint", IM + "/fetch")));
    final String ss = this.subordinateStatement();
    this.client.respond(FETCH, ss);
    assertThat(this.client.fetch(IM_ID, LEAF_ID).serialize()).isEqualTo(ss);
    assertThat(this.client.requests()).containsExactly(IM_EC, FETCH);
  }

  @Test
  void entityConfigurationGivenByCaller() throws Exception {
    final EntityConfigurationJwt superior = EntityConfigurationJwt.parse(
        this.entityConfiguration(IM, Map.of("federation_fetch_endpoint", IM + "/fetch")));
    this.client.respond(FETCH, this.subordinateStatement());
    this.client.fetch(superior, LEAF_ID);
    assertThat(this.client.requests()).containsExactly(FETCH);

    final EntityConfigurationJwt intermediate = EntityConfigurationJwt.parse(
        this.entityConfiguration(IM, Map.of("federation_list_endpoint", IM + "/list")));
    this.client.respond(URI.create(IM + "/list"), "[]");
    assertThat(this.client.subordinateListing(intermediate)).isEmpty();
    assertThat(FederationEndpoint.SUBORDINATE_LISTING.getMetadataParameter()).isEqualTo("federation_list_endpoint");
    assertThat(FederationEndpoint.ENTITY_CONFIGURATION.getMetadataParameter()).isNull();
  }

  @Test
  void issuerIsChecked() throws Exception {
    final EntityConfigurationJwt superior = EntityConfigurationJwt.parse(
        this.entityConfiguration(IM, Map.of("federation_fetch_endpoint", IM + "/fetch")));
    final Map<String, Object> ssClaims = TestJwts.claims(TA, LEAF);
    ssClaims.put("jwks", TestJwts.jwks(this.key));
    this.client.respond(FETCH, TestJwts.sign("entity-statement+jwt", this.key, ssClaims));
    assertThat(this.assertInvalid(() -> this.client.fetch(superior, LEAF_ID)).message()).contains(TA);

    final EntityConfigurationJwt issuer = EntityConfigurationJwt.parse(
        this.entityConfiguration(TMI, Map.of("federation_trust_mark_endpoint", TMI + "/tm")));
    final Map<String, Object> tmClaims = TestJwts.claims(TA, LEAF);
    tmClaims.put("trust_mark_type", TM_TYPE);
    this.client.respond(URI.create(TMI + "/tm?trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified"
        + "&sub=https%3A%2F%2Frp.example.com"), "application/trust-mark+jwt",
        TestJwts.sign("trust-mark+jwt", this.key, tmClaims));
    assertThat(this.assertInvalid(() -> this.client.trustMark(issuer, TM_TYPE, LEAF_ID)).message()).contains(TA);
    this.assertInvalid(() -> this.client.withCacheMode(CacheMode.NO_CACHE).trustMark(issuer, TM_TYPE, LEAF_ID));
  }

  @Test
  void subordinateListing() throws Exception {
    final URI list = URI.create(IM + "/list");
    final URI filtered = URI.create(IM + "/list?entity_type=openid_relying_party");
    this.client.respond(IM_EC, this.entityConfiguration(IM, Map.of("federation_list_endpoint", list.toString())));
    this.client.respond(list, "[\"%s\"]".formatted(LEAF));
    this.client.respond(filtered, "[]");
    assertThat(this.client.subordinateListing(IM_ID)).containsExactly(LEAF_ID);
    assertThat(this.client.subordinateListing(IM_ID, SubordinateListingFilter.of(EntityType.OPENID_RELYING_PARTY)))
        .isEmpty();
    assertThat(this.client.requests()).containsExactly(IM_EC, list, IM_EC, filtered);
  }

  @Test
  void trustMarkAndListing() throws Exception {
    final URI tm = URI.create(TMI + "/tm?trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified"
        + "&sub=https%3A%2F%2Frp.example.com");
    final URI marked = URI.create(TMI + "/marked?trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified");
    this.client.respond(TMI_EC, this.entityConfiguration(TMI, Map.of(
        "federation_trust_mark_endpoint", TMI + "/tm",
        "federation_trust_mark_list_endpoint", TMI + "/marked")));
    this.client.respond(tm, "application/trust-mark+jwt", this.trustMark());
    this.client.respond(marked, "[\"%s\"]".formatted(LEAF));
    assertThat(this.client.trustMark(TMI_ID, TM_TYPE, LEAF_ID).getSubject()).isEqualTo(LEAF_ID);
    assertThat(this.client.trustMarkedListing(TMI_ID, TM_TYPE, null)).containsExactly(LEAF_ID);
  }

  @Test
  void trustMarkStatusUsesIssuerOfTrustMark() throws Exception {
    final URI status = URI.create(TMI + "/status");
    final TrustMarkJwt trustMark = TrustMarkJwt.parse(this.trustMark());
    this.client.respond(TMI_EC, this.entityConfiguration(TMI,
        Map.of("federation_trust_mark_status_endpoint", status.toString())));
    this.client.respond(status, "application/trust-mark-status-response+jwt", this.status(trustMark));
    assertThat(this.client.trustMarkStatus(trustMark).getTrustMark().serialize()).isEqualTo(trustMark.serialize());
    assertThat(this.client.requests()).containsExactly(TMI_EC, status);

    final EntityConfigurationJwt other = EntityConfigurationJwt.parse(
        this.entityConfiguration(IM, Map.of("federation_trust_mark_status_endpoint", status.toString())));
    assertThatThrownBy(() -> this.client.trustMarkStatus(other, trustMark))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void resolve() throws Exception {
    final URI resolve = URI.create(IM + "/resolve?sub=https%3A%2F%2Frp.example.com"
        + "&trust_anchor=https%3A%2F%2Fta.example.com");
    this.client.respond(IM_EC, this.entityConfiguration(IM, Map.of("federation_resolve_endpoint", IM + "/resolve")));
    this.client.respond(resolve, "application/resolve-response+jwt", this.resolveResponse());
    assertThat(this.client.resolve(IM_ID, LEAF_ID, List.of(new EntityID(TA)), List.of()).getSubject())
        .isEqualTo(LEAF_ID);
  }

  @Test
  void historicalKeys() throws Exception {
    final URI endpoint = URI.create(IM + "/historical");
    this.client.respond(IM_EC, this.entityConfiguration(IM,
        Map.of("federation_historical_keys_endpoint", endpoint.toString())));
    this.client.respond(endpoint, "application/jwk-set+jwt",
        TestJwts.sign("jwk-set+jwt", this.key, TestJwts.historicalKeys(IM)));
    final HistoricalKeysJwt historicalKeys = this.client.historicalKeys(IM_ID);
    assertThat(historicalKeys.getIssuer()).isEqualTo(IM_ID);
    assertThat(historicalKeys.getKeys().getKeys()).hasSize(1);
    assertThat(this.client.requests()).containsExactly(IM_EC, endpoint);

    // Another entity's keys are rejected by the shortcut, but not by the basic method
    this.client.respond(endpoint, "application/jwk-set+jwt",
        TestJwts.sign("jwk-set+jwt", this.key, TestJwts.historicalKeys(TA)));
    final FederationFetchException e =
        catchThrowableOfType(FederationFetchException.class, () -> this.client.historicalKeys(IM_ID));
    assertThat(e.getError().type()).isEqualTo(FetchError.Type.INVALID_RESPONSE);
    assertThat(this.client.historicalKeys(endpoint).getIssuer()).isEqualTo(new EntityID(TA));

    this.client.respond(IM_EC, this.entityConfiguration(IM, Map.of()));
    this.assertNoEndpoint(() -> this.client.historicalKeys(IM_ID));
  }

  @Test
  void noFederationEntityMetadata() {
    final Map<String, Object> claims = TestJwts.entityConfiguration(IM, this.key);
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "RP")));
    this.client.respond(IM_EC, TestJwts.sign("entity-statement+jwt", this.key, claims));
    this.assertNoEndpoint(() -> this.client.fetch(IM_ID, LEAF_ID));
    assertThat(this.client.requests()).containsExactly(IM_EC);
  }

  @Test
  void missingEndpoint() {
    this.client.respond(IM_EC, this.entityConfiguration(IM, Map.of("federation_list_endpoint", IM + "/list")));
    final FetchError error = this.assertNoEndpoint(() -> this.client.fetch(IM_ID, LEAF_ID));
    assertThat(error.message()).isEqualTo("%s publishes no federation_fetch_endpoint".formatted(IM));
  }

  @SuppressWarnings("HttpUrlsUsage")
  @ParameterizedTest
  @ValueSource(strings = {"http://im.example.com/fetch", "https://im.example.com/fetch#x", "/fetch", "not a url"})
  void invalidEndpoint(final String endpoint) throws Exception {
    final EntityConfigurationJwt superior =
        EntityConfigurationJwt.parse(this.entityConfiguration(IM, Map.of("federation_fetch_endpoint", endpoint)));
    this.assertNoEndpoint(() -> this.client.fetch(superior, LEAF_ID));
    final EntityConfigurationJwt notString =
        EntityConfigurationJwt.parse(this.entityConfiguration(IM, Map.of("federation_fetch_endpoint", 17)));
    this.assertNoEndpoint(() -> this.client.fetch(notString, LEAF_ID));
    assertThat(this.client.requests()).isEmpty();
    assertThatThrownBy(() -> FederationEndpoint.ENTITY_CONFIGURATION.getEndpointUri(superior))
        .isInstanceOf(IllegalStateException.class);
  }

  @Test
  void lookupUsesCacheWhateverTheModeOfTheCall() throws Exception {
    final InMemoryCacheStore store = new InMemoryCacheStore(this.clockSettings);
    final StubFederationClient cached = new StubFederationClient(new CacheSettings(store,
        Map.of(FederationEndpoint.ENTITY_CONFIGURATION, CacheMode.USE_CACHE, FederationEndpoint.FETCH,
            CacheMode.USE_CACHE), CacheSettings.DEFAULT_TIME_TO_LIVE, CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE,
        CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE, CacheSettings.DEFAULT_REFRESH_FACTOR,
        CacheSettings.DEFAULT_REFRESH_PERIOD, CacheSettings.DEFAULT_RETRY_DELAY, this.clockSettings));
    cached.respond(IM_EC, this.entityConfiguration(IM, Map.of("federation_fetch_endpoint", IM + "/fetch")));
    cached.respond(FETCH, this.subordinateStatement());

    final FederationClient refresh = cached.withCacheMode(CacheMode.REFRESH);
    refresh.fetch(IM_ID, LEAF_ID);
    refresh.fetch(IM_ID, LEAF_ID);
    cached.withCacheMode(CacheMode.NO_CACHE).fetch(IM_ID, LEAF_ID);
    assertThat(cached.calls(IM_EC)).isEqualTo(1);
    assertThat(cached.calls(FETCH)).isEqualTo(3);

    cached.fetch(IM_ID, LEAF_ID);
    assertThat(cached.calls(FETCH)).isEqualTo(3);
  }

  @Test
  void lookupWithoutCacheFetches() throws Exception {
    this.client.respond(IM_EC, this.entityConfiguration(IM, Map.of("federation_fetch_endpoint", IM + "/fetch")));
    this.client.respond(FETCH, this.subordinateStatement());
    this.client.fetch(IM_ID, LEAF_ID);
    this.client.withCacheMode(CacheMode.NO_CACHE).fetch(IM_ID, LEAF_ID);
    assertThat(this.client.calls(IM_EC)).isEqualTo(2);
  }

  @Test
  void defaultMethodsOfInterface() throws Exception {
    final FederationClient mock = Mockito.mock(FederationClient.class, Mockito.CALLS_REAL_METHODS);
    final EntityConfigurationJwt superior = EntityConfigurationJwt.parse(this.entityConfiguration(IM, Map.of(
        "federation_fetch_endpoint", IM + "/fetch",
        "federation_list_endpoint", IM + "/list")));
    final SubordinateStatementJwt ss = SubordinateStatementJwt.parse(this.subordinateStatement());
    doReturn(superior).when(mock).entityConfiguration(eq(IM_ID), isNull());
    doReturn(ss).when(mock).fetch(any(URI.class), any(EntityID.class));
    doReturn(List.of(LEAF_ID)).when(mock).subordinateListing(any(URI.class), any(SubordinateListingFilter.class));

    assertThat(mock.fetch(IM_ID, LEAF_ID)).isSameAs(ss);
    verify(mock).fetch(URI.create(IM + "/fetch"), LEAF_ID);
    assertThat(mock.subordinateListing(IM_ID)).containsExactly(LEAF_ID);
    verify(mock).subordinateListing(URI.create(IM + "/list"), SubordinateListingFilter.NONE);

    final EntityConfigurationJwt other = EntityConfigurationJwt.parse(
        this.entityConfiguration(TA, Map.of("federation_fetch_endpoint", IM + "/fetch")));
    this.assertInvalid(() -> mock.fetch(other, LEAF_ID));
  }

  private FetchError assertInvalid(final Executable call) {
    final FederationFetchException e = catchThrowableOfType(FederationFetchException.class, call::execute);
    assertThat(e).isNotNull();
    assertThat(e.getError().type()).isEqualTo(FetchError.Type.INVALID_RESPONSE);
    return e.getError();
  }

  private FetchError assertNoEndpoint(final Executable call) {
    final FederationFetchException e = catchThrowableOfType(FederationFetchException.class, call::execute);
    assertThat(e).isNotNull();
    assertThat(e.getError().type()).isEqualTo(FetchError.Type.NO_ENDPOINT);
    return e.getError();
  }

  private String entityConfiguration(final String entityId, final Map<String, Object> federationEntity) {
    final Map<String, Object> claims = TestJwts.entityConfiguration(entityId, this.key);
    final Map<String, Object> metadata = new HashMap<>();
    metadata.put("federation_entity", new LinkedHashMap<>(federationEntity));
    claims.put("metadata", metadata);
    return TestJwts.sign("entity-statement+jwt", this.key, claims);
  }

  private String subordinateStatement() {
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("jwks", TestJwts.jwks(this.key));
    return TestJwts.sign("entity-statement+jwt", this.key, claims);
  }

  private String trustMark() {
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.put("trust_mark_type", TM_TYPE);
    return TestJwts.sign("trust-mark+jwt", this.key, claims);
  }

  private String status(final TrustMarkJwt trustMark) {
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.remove("sub");
    claims.remove("exp");
    claims.put("trust_mark", trustMark.serialize());
    claims.put("status", "active");
    return TestJwts.sign("trust-mark-status-response+jwt", this.key, claims);
  }

  private String resolveResponse() {
    final String leafEc = TestJwts.sign("entity-statement+jwt", this.key, TestJwts.entityConfiguration(LEAF, this.key));
    final Map<String, Object> ssClaims = TestJwts.claims(TA, LEAF);
    ssClaims.put("jwks", TestJwts.jwks(this.key));
    final String ss = TestJwts.sign("entity-statement+jwt", this.key, ssClaims);
    final String taEc = TestJwts.sign("entity-statement+jwt", this.key, TestJwts.entityConfiguration(TA, this.key));
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "RP")));
    claims.put("trust_chain", List.of(leafEc, ss, taEc));
    return TestJwts.sign("resolve-response+jwt", this.key, claims);
  }

}
