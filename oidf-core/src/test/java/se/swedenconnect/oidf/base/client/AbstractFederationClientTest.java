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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TestJwts;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkStatus;

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static se.swedenconnect.oidf.base.model.TestJwts.IM;
import static se.swedenconnect.oidf.base.model.TestJwts.LEAF;
import static se.swedenconnect.oidf.base.model.TestJwts.TA;
import static se.swedenconnect.oidf.base.model.TestJwts.TMI;
import static se.swedenconnect.oidf.base.model.TestJwts.TM_TYPE;

/**
 * Test cases for {@link AbstractFederationClient}, with a mocked HTTP layer.
 *
 * @author Martin Lindström
 */
class AbstractFederationClientTest {

  private static final String STATEMENT = "application/entity-statement+jwt";

  private static final EntityID LEAF_ID = new EntityID(LEAF);

  private static final URI LEAF_EC = URI.create(LEAF + "/.well-known/openid-federation");

  private static final URI FETCH = URI.create(IM + "/fetch");

  private static final URI LIST = URI.create(IM + "/list");

  private final ECKey key = TestJwts.key("key-1");

  private final StubClient client = new StubClient();

  @Test
  void entityConfiguration() throws Exception {
    final String ec = this.entityConfiguration(LEAF);
    this.client.respond(LEAF_EC, new AbstractFederationClient.HttpResult(200, STATEMENT, ec));
    final EntityConfigurationJwt result = this.client.entityConfiguration(LEAF_ID);
    assertThat(result.serialize()).isEqualTo(ec);
    assertThat(this.client.requests).containsExactly("GET " + LEAF_EC);
  }

  @Test
  void entityConfigurationWithTrailingSlash() throws Exception {
    this.client.respond(LEAF_EC, ok(STATEMENT, this.entityConfiguration(LEAF + "/")));
    this.client.entityConfiguration(new EntityID(LEAF + "/"));
    assertThat(this.client.requests).containsExactly("GET " + LEAF_EC);
    assertThat(AbstractFederationClient.wellKnownUri(new EntityID(LEAF + "/path/")))
        .isEqualTo(URI.create(LEAF + "/path/.well-known/openid-federation"));
  }

  @Test
  void entityConfigurationOfAnotherEntity() {
    this.client.respond(LEAF_EC, ok(STATEMENT, this.entityConfiguration(IM)));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.INVALID_RESPONSE);
  }

  @Test
  void entityConfigurationFromHttpsEcLocation() throws Exception {
    final URI location = URI.create(IM + "/hosted/rp?x=1");
    this.client.respond(location, ok(STATEMENT, this.entityConfiguration(LEAF)));
    this.client.entityConfiguration(LEAF_ID, location.toString());
    assertThat(this.client.requests).containsExactly("GET " + location);
  }

  @Test
  void entityConfigurationFromDataUrl() throws Exception {
    final String ec = this.entityConfiguration(LEAF);
    assertThat(this.client.entityConfiguration(LEAF_ID, "data:application/entity-statement+jwt," + ec).serialize())
        .isEqualTo(ec);
    assertThat(this.client.entityConfiguration(LEAF_ID, "DATA:Application/Entity-Statement+JWT," + ec).serialize())
        .isEqualTo(ec);
    assertThat(this.client.requests).isEmpty();

    this.assertError(() -> this.client.entityConfiguration(LEAF_ID,
        "data:application/entity-statement+jwt," + this.entityConfiguration(IM)), FetchError.Type.INVALID_RESPONSE);
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID, "data:application/entity-statement+jwt,x"),
        FetchError.Type.INVALID_RESPONSE);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "http://im.example.com/hosted/rp",
      "ftp://im.example.com/hosted/rp",
      "data:application/entity-statement+jwt;base64,ZXlK",
      "data:application/jwt,eyJ",
      "https:///no-host",
      "not a url"
  })
  void invalidEcLocation(final String ecLocation) {
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID, ecLocation), FetchError.Type.INVALID_RESPONSE);
    assertThat(this.client.requests).isEmpty();
  }

  @Test
  void errorResponse() {
    this.client.respond(LEAF_EC, new AbstractFederationClient.HttpResult(404, "application/json",
        "{\"error\":\"not_found\",\"error_description\":\"Unknown entity\"}"));
    final FetchError error = this.assertError(() -> this.client.entityConfiguration(LEAF_ID),
        FetchError.Type.HTTP_STATUS);
    assertThat(error.httpStatus()).isEqualTo(404);
    assertThat(error.errorCode()).isEqualTo("not_found");
    assertThat(error.message()).isEqualTo("not_found from %s: Unknown entity".formatted(LEAF_EC));

    this.client.respond(LEAF_EC, new AbstractFederationClient.HttpResult(400, "application/json",
        "{\"error\":\"invalid_request\"}"));
    assertThat(this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.HTTP_STATUS)
        .message()).isEqualTo("invalid_request from %s".formatted(LEAF_EC));

    this.client.respond(LEAF_EC, new AbstractFederationClient.HttpResult(503, "text/html", "<html></html>"));
    final FetchError noCode = this.assertError(() -> this.client.entityConfiguration(LEAF_ID),
        FetchError.Type.HTTP_STATUS);
    assertThat(noCode.message()).isEqualTo("HTTP status 503 from %s".formatted(LEAF_EC));
    assertThat(noCode.errorCode()).isNull();

    this.client.respond(LEAF_EC, new AbstractFederationClient.HttpResult(302, null, null));
    assertThat(this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.HTTP_STATUS)
        .httpStatus()).isEqualTo(302);
  }

  @Test
  void invalidResponses() {
    this.client.respond(LEAF_EC, ok(STATEMENT, null));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.INVALID_RESPONSE);
    this.client.respond(LEAF_EC, ok(STATEMENT, "  "));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.INVALID_RESPONSE);
    this.client.respond(LEAF_EC, ok(STATEMENT, "not a jwt"));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.INVALID_RESPONSE);
    this.client.respond(LEAF_EC,
        ok(STATEMENT, TestJwts.sign("JWT", this.key, TestJwts.entityConfiguration(LEAF, this.key))));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.INVALID_RESPONSE);
  }

  @Test
  void wrongOrMissingContentTypeIsAccepted() throws Exception {
    final String ec = this.entityConfiguration(LEAF);
    this.client.respond(LEAF_EC, ok("application/jwt", ec + "\n"));
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    this.client.respond(LEAF_EC, ok(null, ec));
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
    this.client.respond(LEAF_EC, ok("Application/Entity-Statement+JWT; charset=UTF-8", ec));
    assertThat(this.client.entityConfiguration(LEAF_ID).serialize()).isEqualTo(ec);
  }

  @Test
  void ioErrors() {
    this.client.respond(LEAF_EC, new ConnectException("Connection refused"));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.CONNECTION_ERROR);
    this.client.respond(LEAF_EC, new HttpTimeoutException("request timed out"));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.TIMEOUT);
    this.client.respond(LEAF_EC, new HttpConnectTimeoutException("connect timed out"));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.TIMEOUT);
    this.client.respond(LEAF_EC, new IOException("wrapped", new SocketTimeoutException("Read timed out")));
    this.assertError(() -> this.client.entityConfiguration(LEAF_ID), FetchError.Type.TIMEOUT);
  }

  @Test
  void fetch() throws Exception {
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("jwks", TestJwts.jwks(this.key));
    final String ss = TestJwts.sign("entity-statement+jwt", this.key, claims);
    final URI uri = URI.create(IM + "/fetch?sub=https%3A%2F%2Frp.example.com");
    this.client.respond(uri, ok(STATEMENT, ss));
    final SubordinateStatementJwt result = this.client.fetch(FETCH, LEAF_ID);
    assertThat(result.serialize()).isEqualTo(ss);

    final URI withQuery = URI.create(IM + "/fetch?tenant=a&sub=https%3A%2F%2Frp.example.com");
    this.client.respond(withQuery, ok(STATEMENT, ss));
    this.client.fetch(URI.create(IM + "/fetch?tenant=a"), LEAF_ID);
    this.client.fetch(URI.create(IM + "/fetch?"), LEAF_ID);
    assertThat(this.client.requests).containsExactly("GET " + uri, "GET " + withQuery, "GET " + uri);

    this.client.respond(uri, ok(STATEMENT, this.entityConfiguration(LEAF)));
    this.assertError(() -> this.client.fetch(FETCH, LEAF_ID), FetchError.Type.INVALID_RESPONSE);
  }

  @Test
  void subordinateListing() throws Exception {
    this.client.respond(LIST, ok("application/json", "[\"%s\",\"%s\"]".formatted(LEAF, TMI)));
    assertThat(this.client.subordinateListing(LIST)).containsExactly(LEAF_ID, new EntityID(TMI));

    final URI filtered = URI.create(IM + "/list?entity_type=openid_relying_party&entity_type=federation_entity"
        + "&trust_marked=true&trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified&intermediate=false");
    this.client.respond(filtered, ok("application/json", "[]"));
    assertThat(this.client.subordinateListing(LIST, new SubordinateListingFilter(
        List.of(EntityType.OPENID_RELYING_PARTY, EntityType.FEDERATION_ENTITY), true, TM_TYPE, false))).isEmpty();
    assertThat(this.client.requests).containsExactly("GET " + LIST, "GET " + filtered);

    final URI byType = URI.create(IM + "/list?entity_type=openid_provider&entity_type=openid_relying_party");
    this.client.respond(byType, ok("application/json", "[]"));
    assertThat(this.client.subordinateListing(LIST,
        SubordinateListingFilter.of(EntityType.OPENID_PROVIDER, EntityType.OPENID_RELYING_PARTY))).isEmpty();
    assertThat(SubordinateListingFilter.of()).isEqualTo(SubordinateListingFilter.NONE);
  }

  @ParameterizedTest
  @ValueSource(strings = {"{}", "[1]", "[\"http://rp.example.com\"]", "not json"})
  void invalidListing(final String body) {
    this.client.respond(LIST, ok("application/json", body));
    this.assertError(() -> this.client.subordinateListing(LIST), FetchError.Type.INVALID_RESPONSE);
  }

  @Test
  void trustMark() throws Exception {
    final String trustMark = this.trustMarkJwt();
    final URI endpoint = URI.create(TMI + "/tm");
    final URI uri = URI.create(TMI + "/tm?trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified"
        + "&sub=https%3A%2F%2Frp.example.com");
    this.client.respond(uri, ok("application/trust-mark+jwt", trustMark));
    assertThat(this.client.trustMark(endpoint, TM_TYPE, LEAF_ID).serialize()).isEqualTo(trustMark);
  }

  @Test
  void responseMustMatchTheRequest() {
    final URI fetch = URI.create(IM + "/fetch?sub=https%3A%2F%2Frp.example.com");
    final Map<String, Object> ssClaims = TestJwts.claims(IM, TMI);
    ssClaims.put("jwks", TestJwts.jwks(this.key));
    this.client.respond(fetch, ok(STATEMENT, TestJwts.sign("entity-statement+jwt", this.key, ssClaims)));
    assertThat(this.assertError(() -> this.client.fetch(FETCH, LEAF_ID), FetchError.Type.INVALID_RESPONSE)
        .message()).contains("about " + TMI);

    final URI endpoint = URI.create(TMI + "/tm");
    final URI tm = URI.create(TMI + "/tm?trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified"
        + "&sub=https%3A%2F%2Frp.example.com");
    final Map<String, Object> otherSubject = TestJwts.claims(TMI, IM);
    otherSubject.put("trust_mark_type", TM_TYPE);
    this.client.respond(tm, ok("application/trust-mark+jwt", TestJwts.sign("trust-mark+jwt", this.key, otherSubject)));
    this.assertError(() -> this.client.trustMark(endpoint, TM_TYPE, LEAF_ID), FetchError.Type.INVALID_RESPONSE);
    final Map<String, Object> otherType = TestJwts.claims(TMI, LEAF);
    otherType.put("trust_mark_type", "https://ta.example.com/tm/other");
    this.client.respond(tm, ok("application/trust-mark+jwt", TestJwts.sign("trust-mark+jwt", this.key, otherType)));
    assertThat(this.assertError(() -> this.client.trustMark(endpoint, TM_TYPE, LEAF_ID),
        FetchError.Type.INVALID_RESPONSE).message()).contains("https://ta.example.com/tm/other");

    final URI resolve = URI.create(IM + "/resolve?sub=https%3A%2F%2Frp.example.com"
        + "&trust_anchor=https%3A%2F%2Fta.example.com");
    this.client.respond(resolve, ok("application/resolve-response+jwt", this.resolveResponseAboutIm()));
    this.assertError(() -> this.client.resolve(URI.create(IM + "/resolve"), LEAF_ID, List.of(new EntityID(TA)),
        List.of()), FetchError.Type.INVALID_RESPONSE);
  }

  @Test
  void trustMarkedListing() throws Exception {
    final URI endpoint = URI.create(TMI + "/marked");
    final URI all = URI.create(TMI + "/marked?trust_mark_type=https%3A%2F%2Fta.example.com%2Ftm%2Fcertified");
    final URI one = URI.create(all + "&sub=https%3A%2F%2Frp.example.com");
    this.client.respond(all, ok("application/json", "[\"%s\"]".formatted(LEAF)));
    this.client.respond(one, ok("application/json", "[]"));
    assertThat(this.client.trustMarkedListing(endpoint, TM_TYPE, null)).containsExactly(LEAF_ID);
    assertThat(this.client.trustMarkedListing(endpoint, TM_TYPE, LEAF_ID)).isEmpty();
  }

  @Test
  void parametersAreFormEncoded() throws Exception {
    final URI endpoint = URI.create(TMI + "/marked");
    final URI uri = URI.create(TMI + "/marked?trust_mark_type=a+b%2Bc%26d%3De+%C3%A5%C3%A4%C3%B6+%7E*");
    this.client.respond(uri, ok("application/json", "[]"));
    assertThat(this.client.trustMarkedListing(endpoint, "a b+c&d=e åäö ~*", null)).isEmpty();
    assertThat(this.client.requests).containsExactly("GET " + uri);
  }

  @Test
  void trustMarkStatus() throws Exception {
    final TrustMarkJwt trustMark = TrustMarkJwt.parse(this.trustMarkJwt());
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.remove("sub");
    claims.remove("exp");
    claims.put("trust_mark", trustMark.serialize());
    claims.put("status", "active");
    final URI endpoint = URI.create(TMI + "/status");
    this.client.respond(endpoint, ok("application/trust-mark-status-response+jwt",
        TestJwts.sign("trust-mark-status-response+jwt", this.key, claims)));
    final TrustMarkStatusResponseJwt response = this.client.trustMarkStatus(endpoint, trustMark);
    assertThat(response.getStatus()).isEqualTo(TrustMarkStatus.ACTIVE);
    assertThat(this.client.requests).containsExactly("POST " + endpoint + " trust_mark=" + trustMark.serialize());
  }

  @Test
  void resolve() throws Exception {
    final String leafEc = this.entityConfiguration(LEAF);
    final Map<String, Object> ssClaims = TestJwts.claims(TA, LEAF);
    ssClaims.put("jwks", TestJwts.jwks(this.key));
    final String ss = TestJwts.sign("entity-statement+jwt", this.key, ssClaims);
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "RP")));
    claims.put("trust_chain", List.of(leafEc, ss, this.entityConfiguration(TA)));
    final String response = TestJwts.sign("resolve-response+jwt", this.key, claims);

    final URI endpoint = URI.create(IM + "/resolve");
    final URI uri = URI.create(IM + "/resolve?sub=https%3A%2F%2Frp.example.com&trust_anchor=https%3A%2F%2Fta"
        + ".example.com&trust_anchor=https%3A%2F%2Fim.example.com&entity_type=openid_relying_party");
    this.client.respond(uri, ok("application/resolve-response+jwt", response));
    final ResolveResponseJwt result = this.client.resolve(endpoint, LEAF_ID, List.of(new EntityID(TA),
        new EntityID(IM)), List.of(EntityType.OPENID_RELYING_PARTY));
    assertThat(result.serialize()).isEqualTo(response);
  }

  @Test
  void invalidArguments() {
    assertThatThrownBy(() -> this.client.fetch(URI.create("http://im.example.com/fetch"), LEAF_ID))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.client.fetch(URI.create(IM + "/fetch#x"), LEAF_ID))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.client.fetch(FETCH, new EntityID("http://rp.example.com")))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.client.entityConfiguration(new EntityID("http://rp.example.com")))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.client.resolve(URI.create(IM + "/resolve"), LEAF_ID, List.of(), List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.client.trustMarkStatus(URI.create("http://tmi.example.com/status"),
        TrustMarkJwt.parse(this.trustMarkJwt()))).isInstanceOf(IllegalArgumentException.class);
    assertThat(this.client.requests).isEmpty();
  }

  private FetchError assertError(final Executable call, final FetchError.Type type) {
    final FederationFetchException e = catchThrowableOfType(FederationFetchException.class, call::execute);
    assertThat(e).isNotNull();
    assertThat(e.getError().type()).isEqualTo(type);
    return e.getError();
  }

  private String entityConfiguration(final String entityId) {
    return TestJwts.sign("entity-statement+jwt", this.key, TestJwts.entityConfiguration(entityId, this.key));
  }

  private String resolveResponseAboutIm() {
    final Map<String, Object> ssClaims = TestJwts.claims(TA, IM);
    ssClaims.put("jwks", TestJwts.jwks(this.key));
    final Map<String, Object> claims = TestJwts.claims(IM, IM);
    claims.put("metadata", Map.of("federation_entity", Map.of()));
    claims.put("trust_chain", List.of(this.entityConfiguration(IM),
        TestJwts.sign("entity-statement+jwt", this.key, ssClaims), this.entityConfiguration(TA)));
    return TestJwts.sign("resolve-response+jwt", this.key, claims);
  }

  private String trustMarkJwt() {
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.put("trust_mark_type", TM_TYPE);
    return TestJwts.sign("trust-mark+jwt", this.key, claims);
  }

  private static AbstractFederationClient.HttpResult ok(final String contentType, final String body) {
    return new AbstractFederationClient.HttpResult(200, contentType, body);
  }

  /**
   * A client that gives prepared responses and records the requests.
   */
  private static final class StubClient extends AbstractFederationClient {

    private final Map<URI, Object> responses = new HashMap<>();

    private final List<String> requests = new ArrayList<>();

    void respond(final URI uri, final Object response) {
      this.responses.put(uri, response);
    }

    @Override
    protected @NonNull HttpResult get(final @NonNull URI uri, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException {
      this.requests.add("GET " + uri);
      return this.response(uri);
    }

    @Override
    protected @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
        final @NonNull Map<String, String> headers, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException {
      this.requests.add("POST " + uri + " " + encodedForm);
      return this.response(uri);
    }

    private HttpResult response(final URI uri) throws IOException {
      final Object response = this.responses.get(uri);
      if (response instanceof final IOException e) {
        throw e;
      }
      return response instanceof final HttpResult result ? result : new HttpResult(404, null, null);
    }
  }

}
