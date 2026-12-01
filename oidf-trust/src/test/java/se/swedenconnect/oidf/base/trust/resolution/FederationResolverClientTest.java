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
package se.swedenconnect.oidf.base.trust.resolution;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.CachingTestClient;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TestFederation;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;

/**
 * Test cases for {@link FederationResolverClient}.
 *
 * @author Martin Lindström
 */
class FederationResolverClientTest {

  private static final String TA = "https://ta.example.com";

  private static final String RESOLVER = "https://resolver.example.com";

  private static final String LEAF = "https://rp.example.com";

  private static final String OTHER = "https://other.example.com";

  private static final String TYPE = "https://ta.example.com/tm/certified";

  private static final Instant EXP = NOW.plus(Duration.ofHours(1));

  private final TestFederation federation = new TestFederation()
      .subordinate(TA, RESOLVER).subordinate(TA, LEAF).subordinate(TA, OTHER).resolveEndpoint(RESOLVER);

  private final CachingTestClient client = new CachingTestClient(this.federation);

  private final FederationResolverClient resolverClient =
      new FederationResolverClient(this.client, new ResolverTrustManager(this.client, null, null, CLOCK));

  @Test
  void resolveThroughResolver() throws Exception {
    final TrustMarkJwt trustMark = this.federation.issueTrustMark(TA, LEAF, TYPE, null);
    final Map<String, Object> claims = this.claims(RESOLVER, LEAF, NOW, EXP, LEAF);
    claims.put("trust_marks", List.of(Map.of("trust_mark_type", TYPE, "trust_mark", trustMark.serialize())));
    this.federation.resolveResponse(this.sign(RESOLVER, ResolveResponseJwt.TYPE, claims, null));

    final ResolvedEntity entity = this.resolveLeaf();
    assertThat(entity.getSubject()).isEqualTo(id(LEAF));
    assertThat(entity.getTrustChain().getTrustAnchor()).isEqualTo(id(TA));
    assertThat(entity.getMetadata().getMetadata(EntityType.OPENID_RELYING_PARTY))
        .containsEntry("client_name", "Resolved");
    assertThat(entity.getTrustMarks()).extracting(TrustMarkJwt::serialize).containsExactly(trustMark.serialize());
    assertThat(entity.getResolveResponse()).isNotNull();
    assertThat(entity.getResolveResponse().getIssuer()).isEqualTo(id(RESOLVER));
    assertThat(entity.getExpirationTime()).isEqualTo(EXP);
    assertThat(entity.toString()).contains("resolved by " + RESOLVER);
  }

  @Test
  void responseIsCached() throws Exception {
    this.federation.resolveResponse(this.response(RESOLVER, NOW, EXP));
    this.resolveLeaf();
    this.resolveLeaf();
    assertThat(this.client.requests()).map(URI::getPath).filteredOn("/resolve"::equals).hasSize(1);
  }

  @Test
  void wrongType() throws Exception {
    this.federation.resolveResponse(
        this.sign(RESOLVER, new JOSEObjectType("entity-statement+jwt"), this.claims(RESOLVER, LEAF, NOW, EXP, LEAF),
            null));
    final FederationFetchException e = catchThrowableOfType(FederationFetchException.class, this::resolveLeaf);
    assertThat(e.getError().type()).isEqualTo(FetchError.Type.INVALID_RESPONSE);
    assertThat(e.getMessage()).contains("typ");
  }

  @Test
  void invalidSignature() throws Exception {
    final String kid = this.federation.trusted(RESOLVER).getKeys().getKeys().getFirst().getKeyID();
    this.federation.resolveResponse(
        this.sign(LEAF, ResolveResponseJwt.TYPE, this.claims(RESOLVER, LEAF, NOW, EXP, LEAF), kid));
    assertThatThrownBy(this::resolveLeaf).isInstanceOf(FederationValidationException.class);
  }

  @Test
  void unknownKey() throws Exception {
    this.federation.resolveResponse(
        this.sign(RESOLVER, ResolveResponseJwt.TYPE, this.claims(RESOLVER, LEAF, NOW, EXP, LEAF), "unknown"));
    assertThatThrownBy(this::resolveLeaf).isInstanceOf(FederationValidationException.class)
        .hasMessageContaining("unknown key");
  }

  @Test
  void wrongIssuer() throws Exception {
    this.federation.resolveResponse(this.response(OTHER, NOW, EXP));
    assertThatThrownBy(this::resolveLeaf).isInstanceOf(FederationValidationException.class)
        .hasMessageContaining("has iss " + OTHER);
  }

  @Test
  void wrongSubject() throws Exception {
    this.federation.resolveResponse(this.sign(RESOLVER, ResolveResponseJwt.TYPE,
        this.claims(RESOLVER, OTHER, NOW, EXP, OTHER), null));
    final FederationResolverClient withoutChecks =
        new FederationResolverClient(this.federation, new ResolverTrustManager(this.federation, null, null, CLOCK));
    assertThatThrownBy(() -> withoutChecks.resolve(id(RESOLVER), id(LEAF), id(TA),
        List.of(EntityType.OPENID_RELYING_PARTY), EntityTrust.of("test", this.federation.trusted(TA))))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("has sub " + OTHER);
  }

  @Test
  void issuedInTheFuture() throws Exception {
    this.federation.resolveResponse(this.response(RESOLVER, NOW.plus(Duration.ofMinutes(5)), EXP));
    assertThatThrownBy(this::resolveLeaf).isInstanceOf(FederationValidationException.class)
        .hasMessageContaining("future");
  }

  @Test
  void expired() throws Exception {
    this.federation.resolveResponse(
        this.response(RESOLVER, NOW.minus(Duration.ofHours(2)), NOW.minus(Duration.ofMinutes(5))));
    assertThatThrownBy(this::resolveLeaf).isInstanceOf(FederationValidationException.class)
        .hasMessageContaining("Expired");
  }

  @Test
  void trustChainForAnotherEntity() throws Exception {
    this.federation.resolveResponse(this.sign(RESOLVER, ResolveResponseJwt.TYPE,
        this.claims(RESOLVER, LEAF, NOW, EXP, OTHER), null));
    assertThatThrownBy(this::resolveLeaf).isInstanceOf(FederationValidationException.class)
        .hasMessageContaining("trust_chain");
  }

  @Test
  void resolverAnswersWithError() {
    this.federation.resolveResponse(null);
    final FederationFetchException e = catchThrowableOfType(FederationFetchException.class, this::resolveLeaf);
    assertThat(e.getError().errorCode()).isEqualTo("not_found");
  }

  @Test
  void resolverUnavailable() {
    this.federation.unavailable(RESOLVER);
    assertThatThrownBy(this::resolveLeaf).isInstanceOf(FederationFetchException.class);
  }

  private ResolvedEntity resolveLeaf() throws Exception {
    return this.resolverClient.resolve(id(RESOLVER), id(LEAF), id(TA), List.of(EntityType.OPENID_RELYING_PARTY),
        EntityTrust.of("test", this.federation.trusted(TA)));
  }

  private String response(final String issuer, final Instant iat, final Instant exp) throws Exception {
    return this.sign(issuer, ResolveResponseJwt.TYPE, this.claims(issuer, LEAF, iat, exp, LEAF), null);
  }

  private Map<String, Object> claims(final String issuer, final String subject, final Instant iat, final Instant exp,
      final String chainSubject) throws Exception {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", issuer);
    claims.put("sub", subject);
    claims.put("iat", iat.getEpochSecond());
    claims.put("exp", exp.getEpochSecond());
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "Resolved")));
    claims.put("trust_chain", List.of(this.federation.entityConfiguration(id(chainSubject), null).serialize(),
        this.federation.fetch(id(TA), id(chainSubject)).serialize(),
        this.federation.entityConfiguration(id(TA), null).serialize()));
    return claims;
  }

  private String sign(final String entity, final JOSEObjectType type, final Map<String, Object> claims,
      final @Nullable String kid) {
    return this.federation.signJwt(entity, type, claims, Map.of(), kid);
  }

}
