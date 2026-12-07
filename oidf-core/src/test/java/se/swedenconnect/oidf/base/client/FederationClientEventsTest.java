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
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.cache.InMemoryCacheStore;
import se.swedenconnect.oidf.base.cache.MutableClock;
import se.swedenconnect.oidf.base.event.EntityKeysChangedEvent;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent.Outcome;
import se.swedenconnect.oidf.base.event.StaleValueUsedEvent;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TestJwts;

import java.net.ConnectException;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.model.TestJwts.IM;
import static se.swedenconnect.oidf.base.model.TestJwts.LEAF;
import static se.swedenconnect.oidf.base.model.TestJwts.NOW;
import static se.swedenconnect.oidf.base.model.TestJwts.TMI;
import static se.swedenconnect.oidf.base.model.TestJwts.TM_TYPE;

/**
 * Test cases for the events of the federation client.
 *
 * @author Martin Lindström
 */
class FederationClientEventsTest {

  private static final EntityID LEAF_ID = new EntityID(LEAF);

  private static final EntityID IM_ID = new EntityID(IM);

  private static final EntityID TMI_ID = new EntityID(TMI);

  private static final URI LEAF_EC = URI.create(LEAF + "/.well-known/openid-federation");

  private static final URI IM_EC = URI.create(IM + "/.well-known/openid-federation");

  private static final URI TMI_EC = URI.create(TMI + "/.well-known/openid-federation");

  private static final URI FETCH = URI.create(IM + "/fetch?sub=https%3A%2F%2Frp.example.com");

  private final ECKey key = TestJwts.key("key-1");

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final Recorder recorder = new Recorder();

  private final FederationListeners listeners = new FederationListeners().register(this.recorder);

  @Test
  void callOutcomes() throws Exception {
    final StubFederationClient client = new StubFederationClient(CacheSettings.none(), this.listeners);
    client.respond(LEAF_EC, this.entityConfiguration(LEAF, this.key, Map.of()));
    client.entityConfiguration(LEAF_ID);

    client.respond(LEAF_EC, 500, "{\"error\":\"server_error\"}");
    assertThatThrownBy(() -> client.entityConfiguration(LEAF_ID)).isInstanceOf(FederationFetchException.class);
    client.respond(LEAF_EC, new ConnectException("refused"));
    assertThatThrownBy(() -> client.entityConfiguration(LEAF_ID)).isInstanceOf(FederationFetchException.class);
    client.respond(LEAF_EC, 404, "{\"error\":\"not_found\"}");
    assertThatThrownBy(() -> client.entityConfiguration(LEAF_ID)).isInstanceOf(FederationFetchException.class);
    client.respond(LEAF_EC, "application/entity-statement+jwt", "not a JWT");
    assertThatThrownBy(() -> client.entityConfiguration(LEAF_ID)).isInstanceOf(FederationFetchException.class);

    assertThat(this.recorder.calls).extracting(FederationServiceCallEvent::getOutcome)
        .containsExactly(Outcome.SUCCESS, Outcome.ERROR_RESPONSE, Outcome.UNREACHABLE, Outcome.SUCCESS,
            Outcome.ERROR_RESPONSE);
    final FederationServiceCallEvent first = this.recorder.calls.getFirst();
    assertThat(first.getName()).isEqualTo(FederationServiceCallEvent.NAME);
    assertThat(first.getEndpoint()).isEqualTo(FederationEndpoint.ENTITY_CONFIGURATION);
    assertThat(first.getEntityId()).isEqualTo(LEAF_ID);
    assertThat(first.getUri()).isEqualTo(LEAF_EC);
    assertThat(first.getError()).isNull();
    assertThat(first.getDuration().isNegative()).isFalse();
    assertThat(first.toString()).contains(LEAF);
    assertThat(this.recorder.calls.get(1).getError()).isNotNull();
    assertThat(this.recorder.calls.get(3).getError()).isNull();
  }

  @Test
  void entityOfTheEndpoint() throws Exception {
    final StubFederationClient client = new StubFederationClient(CacheSettings.none(), this.listeners);
    client.respond(IM_EC, this.entityConfiguration(IM, this.key, Map.of("federation_fetch_endpoint", IM + "/fetch")));
    client.respond(FETCH, this.subordinateStatement());
    client.fetch(IM_ID, LEAF_ID);
    client.fetch(FETCH.resolve("/fetch"), LEAF_ID);
    client.withCacheMode(CacheMode.NO_CACHE).fetch(IM_ID, LEAF_ID);

    client.respond(TMI_EC, this.entityConfiguration(TMI, this.key, Map.of("federation_trust_mark_endpoint",
        TMI + "/tm")));
    client.respond(URI.create(TMI + "/tm?trust_mark_type=" + TM_TYPE.replace(":", "%3A").replace("/", "%2F")
        + "&sub=https%3A%2F%2Frp.example.com"), "application/trust-mark+jwt", this.trustMark());
    client.trustMark(TMI_ID, TM_TYPE, LEAF_ID);

    assertThat(this.recorder.calls).extracting(e -> e.getEndpoint() + " " + e.getEntityId()).containsExactly(
        "ENTITY_CONFIGURATION " + IM, "FETCH " + IM, "FETCH null", "ENTITY_CONFIGURATION " + IM, "FETCH " + IM,
        "ENTITY_CONFIGURATION " + TMI, "TRUST_MARK " + TMI);
  }

  @Test
  void noEventsWithoutListeners() throws Exception {
    final StubFederationClient client = new StubFederationClient(CacheSettings.none(), new FederationListeners());
    client.respond(LEAF_EC, this.entityConfiguration(LEAF, this.key, Map.of()));
    client.entityConfiguration(LEAF_ID);
    assertThat(this.recorder.calls).isEmpty();
  }

  @Test
  void staleValueAndChangedKeys() throws Exception {
    final StubFederationClient client = new StubFederationClient(this.cacheSettings(), this.listeners);
    client.respond(LEAF_EC, this.entityConfiguration(LEAF, this.key, Map.of()));
    client.entityConfiguration(LEAF_ID);

    this.clock.advance(Duration.ofMinutes(40));
    client.respond(LEAF_EC, new ConnectException("refused"));
    client.entityConfiguration(LEAF_ID);
    assertThat(this.recorder.stale).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(StaleValueUsedEvent.NAME);
      assertThat(e.getEndpoint()).isEqualTo(FederationEndpoint.ENTITY_CONFIGURATION);
      assertThat(e.getEntityId()).isEqualTo(LEAF_ID);
      assertThat(e.getUri()).isEqualTo(LEAF_EC);
      assertThat(e.getError().type()).isEqualTo(se.swedenconnect.oidf.base.FetchError.Type.CONNECTION_ERROR);
      assertThat(e.getFetched()).isEqualTo(NOW);
    });

    client.respond(LEAF_EC, this.entityConfiguration(LEAF, this.key, Map.of()));
    client.withCacheMode(CacheMode.REFRESH).entityConfiguration(LEAF_ID);
    assertThat(this.recorder.keys).isEmpty();

    final ECKey newKey = TestJwts.key("key-2");
    client.respond(LEAF_EC, this.entityConfiguration(LEAF, newKey, Map.of()));
    final EntityConfigurationJwt renewed = client.withCacheMode(CacheMode.REFRESH).entityConfiguration(LEAF_ID);
    assertThat(renewed.getJwks().getKeyByKeyId("key-2")).isNotNull();
    assertThat(this.recorder.keys).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(EntityKeysChangedEvent.NAME);
      assertThat(e.getEntityId()).isEqualTo(LEAF_ID);
      assertThat(e.getPreviousKeyIds()).containsExactly("key-1");
      assertThat(e.getKeyIds()).containsExactly("key-2");
    });
  }

  private CacheSettings cacheSettings() {
    final Map<FederationEndpoint, CacheMode> modes = new EnumMap<>(FederationEndpoint.class);
    for (final FederationEndpoint endpoint : FederationEndpoint.values()) {
      modes.put(endpoint, CacheMode.USE_CACHE);
    }
    return new CacheSettings(new InMemoryCacheStore(this.clockSettings), modes, CacheSettings.DEFAULT_TIME_TO_LIVE,
        CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE, CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE,
        CacheSettings.DEFAULT_REFRESH_FACTOR, CacheSettings.DEFAULT_REFRESH_PERIOD, CacheSettings.DEFAULT_RETRY_DELAY,
        this.clockSettings);
  }

  private String entityConfiguration(final String entityId, final ECKey signingKey,
      final Map<String, Object> federationEntity) {
    final Map<String, Object> claims = TestJwts.entityConfiguration(entityId, signingKey);
    claims.put("iat", this.clock.instant().getEpochSecond());
    claims.put("exp", this.clock.instant().plusSeconds(3600).getEpochSecond());
    if (!federationEntity.isEmpty()) {
      final Map<String, Object> metadata = new HashMap<>();
      metadata.put("federation_entity", new LinkedHashMap<>(federationEntity));
      claims.put("metadata", metadata);
    }
    return TestJwts.sign("entity-statement+jwt", signingKey, claims);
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

  private static final class Recorder implements FederationClientListener {

    private final List<FederationServiceCallEvent> calls = new ArrayList<>();

    private final List<StaleValueUsedEvent> stale = new ArrayList<>();

    private final List<EntityKeysChangedEvent> keys = new ArrayList<>();

    @Override
    public void onServiceCall(final @NonNull FederationServiceCallEvent event) {
      this.calls.add(event);
    }

    @Override
    public void onStaleValueUsed(final @NonNull StaleValueUsedEvent event) {
      this.stale.add(event);
    }

    @Override
    public void onEntityKeysChanged(final @NonNull EntityKeysChangedEvent event) {
      this.keys.add(event);
    }
  }

}
