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

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.auth.ClientAuthentication;
import se.swedenconnect.oidf.base.client.auth.ClientAuthenticationCallback;
import se.swedenconnect.oidf.base.client.auth.ClientAuthenticationRequest;
import se.swedenconnect.oidf.base.client.auth.PrivateKeyJwtAuthentication;
import se.swedenconnect.oidf.base.cache.InMemoryCacheStore;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.keys.TestCredentials;
import se.swedenconnect.oidf.base.model.TestJwts;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static se.swedenconnect.oidf.base.model.TestJwts.IM;
import static se.swedenconnect.oidf.base.model.TestJwts.LEAF;
import static se.swedenconnect.oidf.base.model.TestJwts.NOW;

/**
 * Test cases for client authentication at federation endpoints in {@link AbstractFederationClient}.
 *
 * @author Martin Lindström
 */
class FederationClientAuthenticationTest {

  private static final EntityID LEAF_ID = new EntityID(LEAF);

  private static final EntityID IM_ID = new EntityID(IM);

  private static final URI IM_EC = URI.create(IM + "/.well-known/openid-federation");

  private static final URI FETCH = URI.create(IM + "/fetch");

  private static final URI FETCH_WITH_QUERY = URI.create(IM + "/fetch?sub=https%3A%2F%2Frp.example.com");

  private final ECKey key = TestJwts.key("key-1");

  @Test
  void requiredAuthenticationIsSentInThePostBody() throws Exception {
    final List<ClientAuthenticationRequest> requests = new ArrayList<>();
    final StubFederationClient client = new StubFederationClient(CacheSettings.none(), request -> {
      requests.add(request);
      return Optional.of(new ClientAuthentication("test", Map.of("Authorization", "Basic x"),
          Map.of("client_id", LEAF)));
    });
    client.respond(IM_EC, this.entityConfiguration(Map.of("federation_fetch_endpoint_auth_methods",
        List.of("private_key_jwt", "client_secret_basic"), "endpoint_auth_signing_alg_values_supported",
        List.of("ES256", "PS256"))));
    client.respond(FETCH, this.subordinateStatement());

    assertThat(client.fetch(IM_ID, LEAF_ID).getSubject()).isEqualTo(LEAF_ID);
    assertThat(client.requests()).containsExactly(IM_EC, FETCH);
    assertThat(form(client.form(FETCH))).containsEntry("sub", LEAF).containsEntry("client_id", LEAF);
    assertThat(client.headers(FETCH)).containsEntry("Authorization", "Basic x");
    assertThat(requests).singleElement().satisfies(request -> {
      assertThat(request.getEndpoint()).isEqualTo(FederationEndpoint.FETCH);
      assertThat(request.getUri()).isEqualTo(FETCH);
      assertThat(request.getEntityId()).isEqualTo(IM_ID);
      assertThat(request.getMethods()).containsExactly("private_key_jwt", "client_secret_basic");
      assertThat(request.accepts("private_key_jwt")).isTrue();
      assertThat(request.getSigningAlgorithms()).containsExactly(JWSAlgorithm.ES256, JWSAlgorithm.PS256);
      assertThat(request.toString()).contains("FETCH", IM);
    });
  }

  @Test
  void declinedRequiredAuthenticationFailsWithoutACall() throws Exception {
    final List<FederationServiceCallEvent> events = new ArrayList<>();
    final FederationListeners listeners = new FederationListeners()
        .add(FederationClientListener.class, new FederationClientListener() {
          @Override
          public void onServiceCall(final @NonNull FederationServiceCallEvent event) {
            events.add(event);
          }
        });
    final StubFederationClient client = new StubFederationClient(CacheSettings.none(), listeners);
    client.respond(IM_EC, this.entityConfiguration(Map.of("federation_fetch_endpoint_auth_methods",
        List.of("private_key_jwt"))));

    final FederationFetchException e =
        catchThrowableOfType(FederationFetchException.class, () -> client.fetch(IM_ID, LEAF_ID));
    assertThat(e.getError().type()).isEqualTo(FetchError.Type.AUTHENTICATION_REQUIRED);
    assertThat(e.getMessage()).contains("private_key_jwt");
    assertThat(client.requests()).containsExactly(IM_EC);
    assertThat(events).extracting(FederationServiceCallEvent::getEndpoint)
        .containsExactly(FederationEndpoint.ENTITY_CONFIGURATION);
  }

  @Test
  void signingFailureWhenAuthenticationIsRequired() {
    final StubFederationClient client = new StubFederationClient(CacheSettings.none(), request -> {
      throw new FederationSigningException("no key");
    });
    client.respond(IM_EC, this.entityConfiguration(Map.of("federation_fetch_endpoint_auth_methods",
        List.of("private_key_jwt"))));
    final FederationFetchException e =
        catchThrowableOfType(FederationFetchException.class, () -> client.fetch(IM_ID, LEAF_ID));
    assertThat(e.getError().type()).isEqualTo(FetchError.Type.AUTHENTICATION_REQUIRED);
    assertThat(e.getMessage()).contains("no key");
  }

  @Test
  void optionalAuthenticationIsLeftOutWhenDeclined() throws Exception {
    final StubFederationClient client = new StubFederationClient(CacheSettings.none(),
        ClientAuthenticationCallback.none());
    client.respond(IM_EC, this.entityConfiguration(Map.of("federation_fetch_endpoint_auth_methods",
        List.of("none", "private_key_jwt"))));
    client.respond(FETCH_WITH_QUERY, this.subordinateStatement());
    client.fetch(IM_ID, LEAF_ID);
    assertThat(client.requests()).containsExactly(IM_EC, FETCH_WITH_QUERY);
    assertThat(HttpClientFederationClient.builder().clientAuthentication(ClientAuthenticationCallback.none()).build())
        .isNotNull();
  }

  @Test
  void noAuthenticationWithoutMetadataOrWithNone() throws Exception {
    final List<ClientAuthenticationRequest> requests = new ArrayList<>();
    final StubFederationClient client = new StubFederationClient(CacheSettings.none(), request -> {
      requests.add(request);
      return Optional.empty();
    });
    client.respond(IM_EC, this.entityConfiguration(Map.of("federation_fetch_endpoint_auth_methods",
        List.of("none"))));
    client.respond(FETCH_WITH_QUERY, this.subordinateStatement());
    client.fetch(IM_ID, LEAF_ID);
    client.fetch(FETCH, LEAF_ID);
    assertThat(requests).isEmpty();
    assertThat(client.requests()).containsExactly(IM_EC, FETCH_WITH_QUERY, FETCH_WITH_QUERY);
  }

  @Test
  void privateKeyJwtAtTheStatusEndpoint() throws Exception {
    final PrivateKeyJwtAuthentication authentication = new PrivateKeyJwtAuthentication(LEAF_ID,
        TestCredentials.keys(NOW, TestCredentials.ec("fed-1")), null, null);
    final StubFederationClient client = new StubFederationClient(CacheSettings.none(), authentication);
    final Map<String, Object> metadata = new LinkedHashMap<>();
    metadata.put("federation_trust_mark_status_endpoint", IM + "/status");
    metadata.put("federation_trust_mark_status_endpoint_auth_methods", List.of("private_key_jwt"));
    client.respond(IM_EC, this.entityConfiguration(metadata));
    final URI status = URI.create(IM + "/status");
    client.respond(status, 500, "{}");

    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("trust_mark_type", TestJwts.TM_TYPE);
    final TrustMarkJwt trustMark = TrustMarkJwt.parse(TestJwts.sign("trust-mark+jwt", this.key, claims));
    assertThat(catchThrowableOfType(FederationFetchException.class, () -> client.trustMarkStatus(trustMark)))
        .isNotNull();

    final Map<String, String> form = form(client.form(status));
    assertThat(form).containsKeys("trust_mark", "client_assertion")
        .containsEntry("client_assertion_type", PrivateKeyJwtAuthentication.ASSERTION_TYPE);
    final SignedJWT assertion = SignedJWT.parse(form.get("client_assertion"));
    assertThat(assertion.getJWTClaimsSet().getAudience()).containsExactly(IM);
    assertThat(assertion.getJWTClaimsSet().getIssuer()).isEqualTo(LEAF);
  }

  @Test
  void viewAuthenticatesAndCachesPerEntity() throws Exception {
    final ClockSettings clock = ClockSettings.defaults().withClock(Clock.fixed(NOW, ZoneOffset.UTC));
    final Map<FederationEndpoint, CacheMode> modes = new EnumMap<>(FederationEndpoint.class);
    for (final FederationEndpoint endpoint : FederationEndpoint.values()) {
      modes.put(endpoint, CacheMode.USE_CACHE);
    }
    final StubFederationClient client = new StubFederationClient(new CacheSettings(new InMemoryCacheStore(clock),
        modes, CacheSettings.DEFAULT_TIME_TO_LIVE, CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE,
        CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE, CacheSettings.DEFAULT_REFRESH_FACTOR,
        CacheSettings.DEFAULT_REFRESH_PERIOD, CacheSettings.DEFAULT_RETRY_DELAY, clock));
    client.respond(IM_EC, this.entityConfiguration(Map.of("federation_fetch_endpoint_auth_methods",
        List.of("private_key_jwt", "none"))));
    client.respond(FETCH, this.subordinateStatement());
    client.respond(FETCH_WITH_QUERY, this.subordinateStatement());
    final EntityID op = new EntityID("https://op.example.com");
    final FederationClient asRp = client.withClientAuthentication(new PrivateKeyJwtAuthentication(LEAF_ID,
        TestCredentials.keys(NOW, TestCredentials.ec("rp-1")), null, null));
    final FederationClient asOp = client.withClientAuthentication(new PrivateKeyJwtAuthentication(op,
        TestCredentials.keys(NOW, TestCredentials.ec("op-1")), null, null));

    asRp.fetch(IM_ID, LEAF_ID);
    assertThat(SignedJWT.parse(form(client.form(FETCH)).get("client_assertion")).getJWTClaimsSet().getIssuer())
        .isEqualTo(LEAF);
    asRp.fetch(IM_ID, LEAF_ID);
    assertThat(client.calls(FETCH)).isEqualTo(1);

    asOp.fetch(IM_ID, LEAF_ID);
    assertThat(client.calls(FETCH)).isEqualTo(2);
    assertThat(SignedJWT.parse(form(client.form(FETCH)).get("client_assertion")).getJWTClaimsSet().getIssuer())
        .isEqualTo(op.getValue());

    client.fetch(IM_ID, LEAF_ID);
    client.fetch(IM_ID, LEAF_ID);
    assertThat(client.calls(FETCH_WITH_QUERY)).isEqualTo(1);
    assertThat(client.calls(FETCH)).isEqualTo(2);
    assertThat(client.calls(IM_EC)).isEqualTo(1);

    asRp.withCacheMode(CacheMode.REFRESH).fetch(IM_ID, LEAF_ID);
    assertThat(client.calls(FETCH)).isEqualTo(3);
    client.withCacheMode(CacheMode.USE_CACHE).withClientAuthentication(new PrivateKeyJwtAuthentication(LEAF_ID,
        TestCredentials.keys(NOW, TestCredentials.ec("rp-1")), null, null)).fetch(IM_ID, LEAF_ID);
    assertThat(client.calls(FETCH)).isEqualTo(3);
  }

  @Test
  void callbackWithoutEntity() {
    assertThat(ClientAuthenticationCallback.none().getEntityId()).isNull();
  }

  private static Map<String, String> form(final String encoded) {
    final Map<String, String> form = new HashMap<>();
    for (final String pair : encoded.split("&")) {
      final String[] parts = pair.split("=", 2);
      form.put(URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
          URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
    }
    return form;
  }

  private String entityConfiguration(final Map<String, Object> extra) {
    final Map<String, Object> claims = TestJwts.entityConfiguration(IM, this.key);
    final Map<String, Object> federationEntity = new LinkedHashMap<>();
    federationEntity.put("federation_fetch_endpoint", IM + "/fetch");
    federationEntity.putAll(extra);
    claims.put("metadata", Map.of("federation_entity", federationEntity));
    return TestJwts.sign("entity-statement+jwt", this.key, claims);
  }

  private String subordinateStatement() {
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("jwks", TestJwts.jwks(this.key));
    return TestJwts.sign("entity-statement+jwt", this.key, claims);
  }

}
