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
package se.swedenconnect.oidf.base.model;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;

import java.net.URI;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.model.TestJwts.IM;
import static se.swedenconnect.oidf.base.model.TestJwts.LEAF;
import static se.swedenconnect.oidf.base.model.TestJwts.NOW;
import static se.swedenconnect.oidf.base.model.TestJwts.OWNER;
import static se.swedenconnect.oidf.base.model.TestJwts.TA;
import static se.swedenconnect.oidf.base.model.TestJwts.TMI;
import static se.swedenconnect.oidf.base.model.TestJwts.TM_TYPE;

/**
 * Test cases for {@link EntityStatementJwt}.
 *
 * @author Martin Lindström
 */
class EntityStatementJwtTest {

  private static final String TYPE = "entity-statement+jwt";

  private final ECKey key = TestJwts.key("key-1");

  @Test
  void entityConfiguration() throws Exception {
    final ECKey tmiKey = TestJwts.key("tmi-1");
    final Map<String, Object> tmClaims = TestJwts.claims(TMI, LEAF);
    tmClaims.put("trust_mark_type", TM_TYPE);
    final String trustMark = TestJwts.sign("trust-mark+jwt", tmiKey, tmClaims);

    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "RP"), "federation_entity", Map.of()));
    claims.put("authority_hints", List.of(IM));
    claims.put("trust_anchor_hints", List.of(TA));
    claims.put("trust_marks", List.of(Map.of("trust_mark_type", TM_TYPE, "trust_mark", trustMark)));
    claims.put("crit", List.of("custom"));
    claims.put("custom", "value");
    final String jwt = TestJwts.sign(TYPE, this.key, claims);

    final EntityStatementJwt statement = EntityStatementJwt.parse(jwt);
    assertThat(statement).isInstanceOf(EntityConfigurationJwt.class);
    final EntityConfigurationJwt ec = (EntityConfigurationJwt) statement;
    assertThat(ec.getIssuer()).isEqualTo(new EntityID(LEAF));
    assertThat(ec.getSubject()).isEqualTo(new EntityID(LEAF));
    assertThat(ec.getIssueTime()).isEqualTo(NOW);
    assertThat(ec.getExpirationTime()).isEqualTo(NOW.plusSeconds(3600));
    assertThat(ec.getKeyId()).isEqualTo("key-1");
    assertThat(ec.getJwks().getKeyByKeyId("key-1")).isNotNull();
    assertThat(ec.getClaimsSet().getMetadata()).containsOnlyKeys("openid_relying_party", "federation_entity");
    assertThat(ec.getClaimsSet().getMetadata("openid_relying_party")).containsEntry("client_name", "RP");
    assertThat(ec.getClaimsSet().getMetadata("openid_provider")).isNull();
    assertThat(ec.getClaimsSet().getAuthorityHints()).containsExactly(new EntityID(IM));
    assertThat(ec.getClaimsSet().getTrustAnchorHints()).containsExactly(new EntityID(TA));
    assertThat(ec.getTrustMarks()).hasSize(1);
    assertThat(ec.getTrustMarks().getFirst().getTrustMarkType()).isEqualTo(TM_TYPE);
    assertThat(ec.getClaimsSet().getCriticalExtensionClaims()).containsExactly("custom");
    assertThat(ec.getClaimsSet().getClaim("custom")).isEqualTo("value");
    assertThat(ec.serialize()).isEqualTo(jwt);
    assertThat(ec.getSignedJWT().getHeader().getType().getType()).isEqualTo(TYPE);
  }

  @Test
  void registrationPolicyInEntityConfigurationIsIgnored() throws Exception {
    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
    claims.put("registration_policy", List.of("https://example.com/policy/1"));
    final EntityConfigurationJwt ec = EntityConfigurationJwt.parse(TestJwts.sign(TYPE, this.key, claims));
    assertThat(ec.getSubject()).isEqualTo(new EntityID(LEAF));
  }

  @Test
  void trustAnchorConfiguration() throws Exception {
    final ECKey ownerKey = TestJwts.key("owner-1");
    final Map<String, Object> claims = TestJwts.entityConfiguration(TA, this.key);
    claims.put("trust_mark_issuers", Map.of(TM_TYPE, List.of(TMI), "https://open.example.com", List.of()));
    claims.put("trust_mark_owners", Map.of(TM_TYPE, Map.of("sub", OWNER, "jwks", TestJwts.jwks(ownerKey))));

    final EntityConfigurationJwt ec = EntityConfigurationJwt.parse(TestJwts.sign(TYPE, this.key, claims));
    assertThat(ec.getClaimsSet().getTrustMarkIssuers()).containsEntry(TM_TYPE, List.of(new EntityID(TMI)))
        .containsEntry("https://open.example.com", List.of());
    final TrustMarkOwner owner = Objects.requireNonNull(ec.getClaimsSet().getTrustMarkOwners()).get(TM_TYPE);
    assertThat(owner.subject()).isEqualTo(new EntityID(OWNER));
    assertThat(owner.jwks().getKeyByKeyId("owner-1")).isNotNull();
  }

  @Test
  void subordinateStatement() throws Exception {
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("jwks", TestJwts.jwks(TestJwts.key("leaf-1")));
    claims.put("metadata_policy", Map.of("openid_relying_party", Map.of("scope", Map.of("subset_of", List.of("a")))));
    claims.put("metadata_policy_crit", List.of("regexp"));
    claims.put("constraints", Map.of("max_path_length", 1));
    claims.put("source_endpoint", IM + "/fetch");

    final EntityStatementJwt statement = EntityStatementJwt.parse(TestJwts.sign(TYPE, this.key, claims));
    assertThat(statement).isInstanceOf(SubordinateStatementJwt.class);
    final SubordinateStatementJwt ss = (SubordinateStatementJwt) statement;
    assertThat(ss.getIssuer()).isEqualTo(new EntityID(IM));
    assertThat(ss.getJwks().getKeyByKeyId("leaf-1")).isNotNull();
    assertThat(ss.getClaimsSet().getMetadataPolicies()).containsOnlyKeys("openid_relying_party");
    assertThat(ss.getClaimsSet().getMetadataPolicyCrit()).containsExactly("regexp");
    assertThat(Objects.requireNonNull(ss.getClaimsSet().getTrustChainConstraints()).maxPathLength()).isEqualTo(1);
    assertThat(ss.getClaimsSet().getSourceEndpoint()).isEqualTo(URI.create(IM + "/fetch"));
  }

  @Test
  void fromSignedJwt() throws Exception {
    final SignedJWT jwt = SignedJWT.parse(TestJwts.sign(TYPE, this.key, TestJwts.entityConfiguration(LEAF, this.key)));
    assertThat(new EntityConfigurationJwt(jwt).getSignedJWT()).isSameAs(jwt);
    assertThat(EntityStatementJwt.parse(jwt)).isInstanceOf(EntityConfigurationJwt.class);
    assertThatThrownBy(() -> new SubordinateStatementJwt(jwt)).isInstanceOf(FederationValidationException.class);
    final SignedJWT trustMark = SignedJWT.parse(TestJwts.sign("trust-mark+jwt", this.key, TestJwts.claims(TMI, LEAF)));
    assertThatThrownBy(() -> new EntityConfigurationJwt(trustMark))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("typ");
  }

  @Test
  void kindMustMatch() {
    final String ec = TestJwts.sign(TYPE, this.key, TestJwts.entityConfiguration(LEAF, this.key));
    assertThatThrownBy(() -> SubordinateStatementJwt.parse(ec))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("Not a Subordinate Statement");
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("jwks", TestJwts.jwks(this.key));
    final String ss = TestJwts.sign(TYPE, this.key, claims);
    assertThatThrownBy(() -> EntityConfigurationJwt.parse(ss))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("Not an Entity Configuration");
  }

  @ParameterizedTest
  @ValueSource(strings = { "constraints", "metadata_policy", "metadata_policy_crit", "source_endpoint" })
  void subordinateStatementClaimInEntityConfiguration(final String claim) {
    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
    claims.put(claim, "metadata_policy_crit".equals(claim) ? List.of("x") : "source_endpoint".equals(claim)
        ? IM + "/fetch"
        : Map.of());
    assertThatThrownBy(() -> EntityStatementJwt.parse(TestJwts.sign(TYPE, this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining(claim);
  }

  @ParameterizedTest
  @ValueSource(strings = { "authority_hints", "trust_anchor_hints", "trust_marks", "trust_mark_issuers",
      "trust_mark_owners" })
  void entityConfigurationClaimInSubordinateStatement(final String claim) {
    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("jwks", TestJwts.jwks(this.key));
    claims.put(claim, claim.endsWith("hints") || "trust_marks".equals(claim) ? List.of() : Map.of());
    assertThatThrownBy(() -> EntityStatementJwt.parse(TestJwts.sign(TYPE, this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining(claim);
  }

  @ParameterizedTest
  @ValueSource(strings = { "iss", "sub", "iat", "exp", "jwks" })
  void missingRequiredClaim(final String claim) {
    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
    claims.remove(claim);
    assertThatThrownBy(() -> EntityStatementJwt.parse(TestJwts.sign(TYPE, this.key, claims)))
        .isInstanceOf(FederationValidationException.class)
        .hasMessageContaining(claim);
  }

  @Test
  void wrongOrMissingType() {
    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
    assertThatThrownBy(() -> EntityStatementJwt.parse(TestJwts.sign("trust-mark+jwt", this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("typ");
    assertThatThrownBy(() -> EntityStatementJwt.parse(TestJwts.sign((String) null, this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("typ");
  }

  @Test
  void missingKid() {
    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
    assertThatThrownBy(() -> EntityStatementJwt.parse(
        TestJwts.sign(EntityStatementJwt.TYPE, null, this.key, claims, null)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("kid");
    assertThatThrownBy(() -> EntityStatementJwt.parse(
        TestJwts.sign(EntityStatementJwt.TYPE, "", this.key, claims, null)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("kid");
  }

  @Test
  void unsignedJwt() {
    final Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
    final String header = encoder.encodeToString("{\"alg\":\"none\",\"typ\":\"entity-statement+jwt\"}".getBytes());
    final String payload = encoder.encodeToString("{\"iss\":\"https://rp.example.com\"}".getBytes());
    assertThatThrownBy(() -> EntityStatementJwt.parse(header + "." + payload + "."))
        .isInstanceOf(FederationValidationException.class);
    assertThatThrownBy(() -> EntityStatementJwt.parse("not a jwt"))
        .isInstanceOf(FederationValidationException.class);
  }

  @Test
  void entityIdentifiersAreChecked() {
    for (final String claim : List.of("iss", "sub")) {
      final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
      claims.put(claim, LEAF + "?a=b");
      assertThatThrownBy(() -> EntityStatementJwt.parse(TestJwts.sign(TYPE, this.key, claims)))
          .isInstanceOf(FederationValidationException.class).hasMessageContaining(claim);
    }
    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
    claims.put("authority_hints", List.of(IM + "#frag"));
    assertThatThrownBy(() -> EntityStatementJwt.parse(TestJwts.sign(TYPE, this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("authority_hints");
  }

  @Test
  void httpIsRejected() {
    final String jwt = TestJwts.sign(TYPE, this.key, TestJwts.entityConfiguration("http://localhost:8080", this.key));
    assertThatThrownBy(() -> EntityStatementJwt.parse(jwt)).isInstanceOf(FederationValidationException.class);
  }

  @Test
  void invalidClaimValues() {
    final ECKey other = TestJwts.key("key-1");
    final List<Map<String, Object>> invalid = List.of(
        Map.of("metadata", "x"),
        Map.of("metadata", Map.of("openid_provider", "x")),
        Map.of("authority_hints", IM),
        Map.of("authority_hints", List.of(1)),
        Map.of("crit", "x"),
        Map.of("jwks", Map.of("keys", List.of(this.key.toPublicJWK().toJSONObject(),
            other.toPublicJWK().toJSONObject()))),
        Map.of("jwks", Map.of("keys", "x")),
        Map.of("trust_marks", Map.of()),
        Map.of("trust_marks", List.of(Map.of("trust_mark_type", TM_TYPE))),
        Map.of("trust_marks", List.of(Map.of("trust_mark_type", TM_TYPE, "trust_mark", "x"))),
        Map.of("trust_mark_issuers", Map.of(TM_TYPE, TMI)),
        Map.of("trust_mark_owners", Map.of(TM_TYPE, Map.of("sub", OWNER))),
        Map.of("constraints", Map.of("max_path_length", -1)),
        Map.of("source_endpoint", "not a uri ^"),
        Map.of("iat", "now"));
    for (final Map<String, Object> values : invalid) {
      final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
      claims.putAll(values);
      assertThatThrownBy(() -> EntityStatementJwt.parse(TestJwts.sign(TYPE, this.key, claims)))
          .as(values.toString())
          .isInstanceOf(FederationValidationException.class);
    }
  }

  @Test
  void trustMarkTypeMustMatch() {
    final Map<String, Object> tmClaims = TestJwts.claims(TMI, LEAF);
    tmClaims.put("trust_mark_type", TM_TYPE);
    final String trustMark = TestJwts.sign("trust-mark+jwt", this.key, tmClaims);
    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, this.key);
    claims.put("trust_marks", List.of(Map.of("trust_mark_type", "https://other", "trust_mark", trustMark)));
    assertThatThrownBy(() -> EntityStatementJwt.parse(TestJwts.sign(TYPE, this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("trust_mark_type");
  }

}
