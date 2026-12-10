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
package se.swedenconnect.oidf.base.nimbus.federation;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.federation.policy.MetadataPolicy;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.trust.constraints.EntityIDConstraint;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import se.swedenconnect.oidf.base.nimbus.policy.ValueOperation;

import java.net.URI;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link EntityStatementClaimsSet}, {@link EntityConfigurationClaimsSet} and
 * {@link SubordinateStatementClaimsSet}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("deprecation")
class EntityStatementClaimsSetTest {

  static final String TA = "https://ta.example.com";
  static final String IM = "https://im.example.com";
  static final String LEAF = "https://rp.example.com";
  static final String TMI = "https://tmi.example.com";
  static final String OWNER = "https://owner.example.com";
  static final String TM_TYPE = "https://ta.example.com/tm/certified";
  static final long NOW = Instant.parse("2026-11-19T12:00:00Z").getEpochSecond();

  static final ECKey KEY = key("key-1");

  @Test
  void entityConfiguration() throws Exception {
    final Map<String, Object> claims = ec(LEAF);
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "RP")));
    claims.put("authority_hints", List.of(IM));
    claims.put("trust_anchor_hints", List.of(TA));
    claims.put("trust_marks", List.of(Map.of("trust_mark_type", TM_TYPE, "trust_mark", trustMark())));
    claims.put("crit", List.of("custom"));
    claims.put("custom", "value");

    final EntityStatementClaimsSet parsed = EntityStatementClaimsSet.parse(JWTClaimsSet.parse(claims));
    assertThat(parsed).isInstanceOf(EntityConfigurationClaimsSet.class);
    final EntityConfigurationClaimsSet ec = (EntityConfigurationClaimsSet) parsed;
    assertThat(ec.getIssuerEntityID()).isEqualTo(new EntityID(LEAF));
    assertThat(ec.getSubjectEntityID()).isEqualTo(new EntityID(LEAF));
    assertThat(ec.getIssueTime()).isEqualTo(Date.from(Instant.ofEpochSecond(NOW)));
    assertThat(ec.getExpirationTime()).isEqualTo(Date.from(Instant.ofEpochSecond(NOW + 3600)));
    assertThat(ec.getJWKSet().getKeyByKeyId("key-1")).isNotNull();
    assertThat(ec.getMetadata("openid_relying_party")).containsEntry("client_name", "RP");
    assertThat(ec.getMetadata()).containsOnlyKeys("openid_relying_party");
    assertThat(ec.getAuthorityHints()).containsExactly(new EntityID(IM));
    assertThat(ec.getTrustAnchorHints()).containsExactly(new EntityID(TA));
    assertThat(ec.getTrustMarkEntries()).extracting(TrustMarkEntry::trustMarkType).containsExactly(TM_TYPE);
    assertThat(ec.getCriticalExtensionClaims()).containsExactly("custom");
    assertThat(ec.getClaim("custom")).isEqualTo("value");
  }

  @Test
  void entityConfigurationWithoutMetadata() throws Exception {
    // The Nimbus SDK requires metadata in an Entity Configuration; the specification does not
    assertThat(new EntityConfigurationClaimsSet(JWTClaimsSet.parse(ec(TA))).getMetadata()).isNull();
  }

  @Test
  void trustAnchor() throws Exception {
    final ECKey ownerKey = key("owner-1");
    final Map<String, Object> claims = ec(TA);
    claims.put("trust_mark_issuers", Map.of(TM_TYPE, List.of(TMI), "https://open.example.com", List.of()));
    claims.put("trust_mark_owners", Map.of(TM_TYPE, Map.of("sub", OWNER, "jwks", jwks(ownerKey))));

    final EntityConfigurationClaimsSet ec = new EntityConfigurationClaimsSet(JWTClaimsSet.parse(claims));
    assertThat(ec.getTrustMarkIssuers()).containsEntry(TM_TYPE, List.of(new EntityID(TMI)))
        .containsEntry("https://open.example.com", List.of());
    final TrustMarkOwner owner = Objects.requireNonNull(ec.getTrustMarkOwners()).get(TM_TYPE);
    assertThat(owner.subject()).isEqualTo(new EntityID(OWNER));
    assertThat(owner.jwks().getKeyByKeyId("owner-1")).isNotNull();

    // The deprecated Nimbus method reads the claim of the final specification
    assertThat(ec.getTrustMarksIssuers()).containsEntry(new Identifier(TM_TYPE), List.of(new Issuer(TMI)));
  }

  @Test
  void subordinateStatement() throws Exception {
    final Map<String, Object> claims = ss();
    claims.put("metadata_policy", Map.of("openid_relying_party", Map.of("client_registration_types",
        Map.of("value", "automatic"))));
    claims.put("metadata_policy_crit", List.of("regexp"));
    claims.put("constraints", Map.of("max_path_length", 1, "allowed_entity_types", List.of("openid_provider"),
        "naming_constraints", Map.of("permitted", List.of(".example.com"))));
    claims.put("source_endpoint", IM + "/fetch");

    final EntityStatementClaimsSet parsed = EntityStatementClaimsSet.parse(JWTClaimsSet.parse(claims));
    assertThat(parsed).isInstanceOf(SubordinateStatementClaimsSet.class);
    final SubordinateStatementClaimsSet ss = (SubordinateStatementClaimsSet) parsed;
    assertThat(ss.getMetadataPolicies()).containsOnlyKeys("openid_relying_party");
    assertThat(ss.getMetadataPolicyCrit()).containsExactly("regexp");
    assertThat(ss.getTrustChainConstraints()).isEqualTo(
        new TrustChainConstraints(1, List.of(".example.com"), null, List.of("openid_provider")));
    assertThat(ss.getSourceEndpoint()).isEqualTo(URI.create(IM + "/fetch"));

    // The deprecated Nimbus methods read the claims of the final specification
    assertThat(ss.getCriticalPolicyExtensions()).containsExactly("regexp");
    assertThat(Objects.requireNonNull(ss.getConstraints()).getMaxPathLength()).isEqualTo(1);
    assertThat(ss.getConstraints().getLeafEntityTypeConstraint().getAllowedAsStringList())
        .containsExactly("openid_provider");
    assertThat(ss.getConstraints().getPermittedEntityIDs()).extracting(Object::toString)
        .containsExactly("https://.example.com");
  }

  @Test
  void metadataPolicyUsesOperatorsOfNimbusAddons() throws Exception {
    final Map<String, Object> claims = ss();
    claims.put("metadata_policy", Map.of("openid_relying_party", Map.of(
        "client_registration_types", new LinkedHashMap<>(Map.of("value", "automatic")),
        "contacts", Map.of("regexp", ".*"))));
    final SubordinateStatementClaimsSet ss = new SubordinateStatementClaimsSet(JWTClaimsSet.parse(claims));
    final MetadataPolicy policy = Objects.requireNonNull(ss.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY));
    assertThat(policy.getEntry("client_registration_types").getPolicyOperations())
        .hasOnlyElementsOfType(ValueOperation.class);
    assertThat(policy.getEntry("contacts")).isNull();
    assertThat(ss.getMetadataPolicy(EntityType.OPENID_PROVIDER)).isNull();

    ss.setMetadataPolicyCrit(List.of("regexp"));
    assertThatThrownBy(() -> ss.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY))
        .isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void metadataPolicyThatCannotBeParsedFails() throws Exception {
    final SubordinateStatementClaimsSet ss = new SubordinateStatementClaimsSet(JWTClaimsSet.parse(ss()));
    final net.minidev.json.JSONObject policy = new net.minidev.json.JSONObject();
    policy.put("openid_relying_party", new net.minidev.json.JSONObject(Map.of("contacts", "x")));
    policy.put("openid_provider", "x");
    ss.setClaim("metadata_policy", policy);
    assertThatThrownBy(() -> ss.getMetadataPolicy(EntityType.OPENID_RELYING_PARTY))
        .isInstanceOf(RuntimeParseException.class).hasMessageContaining("cannot be parsed")
        .hasCauseInstanceOf(ParseException.class);
    assertThatThrownBy(() -> ss.getMetadataPolicy(EntityType.OPENID_PROVIDER))
        .isInstanceOf(RuntimeParseException.class)
        .hasRootCauseMessage("The metadata policy for openid_provider is not a JSON object");
  }

  @ParameterizedTest
  @ValueSource(strings = { "constraints", "metadata_policy", "metadata_policy_crit", "source_endpoint" })
  void subordinateStatementClaimInEntityConfiguration(final String claim) {
    final Map<String, Object> claims = ec(LEAF);
    claims.put(claim, "metadata_policy_crit".equals(claim) ? List.of("x") : "source_endpoint".equals(claim)
        ? IM + "/fetch"
        : Map.of());
    assertThatThrownBy(() -> EntityStatementClaimsSet.parse(JWTClaimsSet.parse(claims)))
        .isInstanceOf(ParseException.class).hasMessageContaining(claim);
  }

  @ParameterizedTest
  @ValueSource(strings = { "authority_hints", "trust_anchor_hints", "trust_marks", "trust_mark_issuers",
      "trust_mark_owners" })
  void entityConfigurationClaimInSubordinateStatement(final String claim) {
    final Map<String, Object> claims = ss();
    claims.put(claim, claim.endsWith("hints") || "trust_marks".equals(claim) ? List.of() : Map.of());
    assertThatThrownBy(() -> EntityStatementClaimsSet.parse(JWTClaimsSet.parse(claims)))
        .isInstanceOf(ParseException.class).hasMessageContaining(claim);
  }

  @Test
  void kindMustMatch() {
    assertThatThrownBy(() -> new SubordinateStatementClaimsSet(JWTClaimsSet.parse(ec(LEAF))))
        .isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> new EntityConfigurationClaimsSet(JWTClaimsSet.parse(ss())))
        .isInstanceOf(ParseException.class);
  }

  @ParameterizedTest
  @ValueSource(strings = { "iss", "sub", "iat", "exp", "jwks" })
  void missingRequiredClaim(final String claim) {
    final Map<String, Object> claims = ec(LEAF);
    claims.remove(claim);
    assertThatThrownBy(() -> EntityStatementClaimsSet.parse(JWTClaimsSet.parse(claims)))
        .isInstanceOf(ParseException.class).hasMessageContaining(claim);
  }

  @Test
  void invalidClaimValues() {
    final List<Map<String, Object>> invalid = List.of(
        Map.of("metadata", "x"),
        Map.of("metadata", Map.of("openid_provider", "x")),
        Map.of("authority_hints", List.of(1)),
        Map.of("authority_hints", List.of("not a uri")),
        Map.of("crit", "x"),
        Map.of("jwks", Map.of("keys", List.of(KEY.toPublicJWK().toJSONObject(),
            key("key-1").toPublicJWK().toJSONObject()))),
        Map.of("trust_marks", List.of(Map.of("trust_mark_type", TM_TYPE))),
        Map.of("trust_marks", List.of(Map.of("trust_mark_type", "https://other", "trust_mark", trustMark()))),
        Map.of("trust_mark_issuers", Map.of(TM_TYPE, TMI)),
        Map.of("trust_mark_owners", Map.of(TM_TYPE, Map.of("sub", OWNER))),
        Map.of("trust_anchor", 1));
    for (final Map<String, Object> values : invalid) {
      final Map<String, Object> claims = ec(LEAF);
      claims.putAll(values);
      assertThatThrownBy(() -> EntityStatementClaimsSet.parse(JWTClaimsSet.parse(claims)))
          .as(values.toString()).isInstanceOf(ParseException.class);
    }
    final Map<String, Object> claims = ss();
    claims.put("constraints", Map.of("max_path_length", -1));
    assertThatThrownBy(() -> EntityStatementClaimsSet.parse(JWTClaimsSet.parse(claims)))
        .isInstanceOf(ParseException.class);
  }

  @Test
  void registrationPolicy() throws Exception {
    final Map<String, Object> claims = ss();
    claims.put("registration_policy", List.of("https://example.com/policy/1", "https://example.com/policy/2"));
    final SubordinateStatementClaimsSet ss = (SubordinateStatementClaimsSet) EntityStatementClaimsSet.parse(
        JWTClaimsSet.parse(claims));
    assertThat(ss.getRegistrationPolicy()).containsExactly(URI.create("https://example.com/policy/1"),
        URI.create("https://example.com/policy/2"));

    final SubordinateStatementClaimsSet without = (SubordinateStatementClaimsSet) EntityStatementClaimsSet.parse(
        JWTClaimsSet.parse(ss()));
    assertThat(without.getRegistrationPolicy()).isNull();

    for (final Object invalid : List.of("https://example.com/policy/1", List.of(1), List.of("not a uri"))) {
      final Map<String, Object> invalidClaims = ss();
      invalidClaims.put("registration_policy", invalid);
      assertThatThrownBy(() -> EntityStatementClaimsSet.parse(JWTClaimsSet.parse(invalidClaims)))
          .as(invalid.toString()).isInstanceOf(ParseException.class);
    }

    without.setRegistrationPolicy(List.of(URI.create("https://example.com/policy/1")));
    assertThat(new SubordinateStatementClaimsSet(without.toJWTClaimsSet()).getRegistrationPolicy())
        .containsExactly(URI.create("https://example.com/policy/1"));
    without.setRegistrationPolicy(null);
    assertThat(without.getRegistrationPolicy()).isNull();
    assertThatThrownBy(() -> without.setRegistrationPolicy(List.of())).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void buildEntityConfiguration() throws Exception {
    final EntityConfigurationClaimsSet ec = new EntityConfigurationClaimsSet(new EntityID(TA),
        new Date(NOW * 1000), new Date((NOW + 60) * 1000), new JWKSet(KEY));
    ec.setTrustAnchorHints(List.of(new EntityID(IM)));
    ec.setTrustMarkEntries(List.of(new TrustMarkEntry(TM_TYPE, SignedJWT.parse(trustMark()))));
    ec.setTrustMarkIssuers(Map.of(TM_TYPE, List.of(new EntityID(TMI))));
    ec.setTrustMarkOwners(Map.of(TM_TYPE, new TrustMarkOwner(new EntityID(OWNER), new JWKSet(key("o")))));
    ec.setTrustAnchor(new EntityID(TA));

    final EntityConfigurationClaimsSet parsed = new EntityConfigurationClaimsSet(ec.toJWTClaimsSet());
    assertThat(parsed.getJWKSet().getKeyByKeyId("key-1").isPrivate()).isFalse();
    assertThat(parsed.getTrustAnchorHints()).containsExactly(new EntityID(IM));
    assertThat(parsed.getTrustMarkEntries()).extracting(TrustMarkEntry::trustMarkType).containsExactly(TM_TYPE);
    assertThat(parsed.getTrustMarkIssuers()).containsEntry(TM_TYPE, List.of(new EntityID(TMI)));
    assertThat(parsed.getTrustMarkOwners()).containsKey(TM_TYPE);
    assertThat(parsed.getTrustAnchor()).isEqualTo(new EntityID(TA));
    assertThat(parsed.getTrustAnchorID()).isEqualTo(new EntityID(TA));
  }

  @Test
  void buildSubordinateStatement() throws Exception {
    final SubordinateStatementClaimsSet ss = new SubordinateStatementClaimsSet(new EntityID(IM), new EntityID(LEAF),
        new Date(NOW * 1000), new Date((NOW + 60) * 1000), new JWKSet(KEY));
    ss.setTrustChainConstraints(new TrustChainConstraints(2, null, List.of("east.example.com"), List.of()));
    ss.setMetadataPolicyCrit(List.of("regexp"));
    ss.setSourceEndpoint(URI.create(IM + "/fetch"));
    assertThatThrownBy(() -> ss.setMetadataPolicyCrit(List.of())).isInstanceOf(IllegalArgumentException.class);

    final SubordinateStatementClaimsSet parsed = new SubordinateStatementClaimsSet(ss.toJWTClaimsSet());
    assertThat(parsed.getTrustChainConstraints())
        .isEqualTo(new TrustChainConstraints(2, null, List.of("east.example.com"), List.of()));
    assertThat(parsed.getMetadataPolicyCrit()).containsExactly("regexp");
    assertThat(parsed.getSourceEndpoint()).isEqualTo(URI.create(IM + "/fetch"));
  }

  @Test
  void metadataAndPolicyFromMaps() throws Exception {
    final SubordinateStatementClaimsSet ss = new SubordinateStatementClaimsSet(new EntityID(IM), new EntityID(LEAF),
        new Date(NOW * 1000), new Date((NOW + 60) * 1000), new JWKSet(KEY));
    final Map<String, Object> rp = Map.of("client_name", "RP", "require_auth_time", false);
    final Map<String, Object> policy = Map.of("client_name", Map.of("value", "RP"));
    ss.setMetadata(EntityType.OPENID_RELYING_PARTY, rp);
    ss.setMetadata(EntityType.FEDERATION_ENTITY, Map.of("organization_name", "Org"));
    ss.setMetadataPolicies(Map.of("openid_relying_party", policy,
        "federation_entity", Map.of("contacts", Map.of("add", List.of("a@example.com")))));

    final SubordinateStatementClaimsSet parsed = new SubordinateStatementClaimsSet(ss.toJWTClaimsSet());
    assertThat(parsed.getMetadata("openid_relying_party")).isEqualTo(rp);
    assertThat(parsed.getMetadata()).containsOnlyKeys("openid_relying_party", "federation_entity");
    assertThat(parsed.getMetadataPolicies()).containsEntry("openid_relying_party", policy)
        .containsOnlyKeys("openid_relying_party", "federation_entity");

    ss.setMetadata(EntityType.FEDERATION_ENTITY, null);
    assertThat(ss.getMetadata()).containsOnlyKeys("openid_relying_party");
    ss.setMetadata(EntityType.OPENID_RELYING_PARTY, null);
    ss.setMetadataPolicies(Map.of());
    assertThat(ss.toJWTClaimsSet().getClaims()).doesNotContainKey("metadata_policy");
    ss.setMetadataPolicies(Map.of("openid_relying_party", policy));
    ss.setMetadataPolicies(null);
    assertThat(ss.toJWTClaimsSet().getClaims()).doesNotContainKeys("metadata", "metadata_policy");
  }

  @Test
  void deprecatedSettersWriteFinalClaimNames() throws Exception {
    final EntityConfigurationClaimsSet ec = new EntityConfigurationClaimsSet(new EntityID(TA),
        new Date(NOW * 1000), new Date((NOW + 60) * 1000), new JWKSet(KEY));
    ec.setTrustMarksIssuers(Map.of(new Identifier(TM_TYPE), List.of(new Issuer(TMI))));
    ec.setTrustAnchorID(new EntityID(TA));
    ec.setTrustMarks(List.of(new com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkEntry(
        new Identifier(TM_TYPE), SignedJWT.parse(trustMark()))));
    assertThat(ec.toJSONObject()).containsKeys("trust_mark_issuers", "trust_anchor", "trust_marks")
        .doesNotContainKeys("trust_marks_issuers", "trust_anchor_id");
    assertThat(ec.getTrustMarkEntries()).hasSize(1);
    assertThat(ec.getTrustMarks()).extracting(e -> e.getID().getValue()).containsExactly(TM_TYPE);

    final SubordinateStatementClaimsSet ss = new SubordinateStatementClaimsSet(new EntityID(IM), new EntityID(LEAF),
        new Date(NOW * 1000), new Date((NOW + 60) * 1000), new JWKSet(KEY));
    ss.setCriticalPolicyExtensions(List.of("regexp"));
    ss.setConstraints(new com.nimbusds.openid.connect.sdk.federation.trust.constraints.TrustChainConstraints(3,
        List.of(EntityIDConstraint.parse("https://.example.com")), null, null));
    assertThat(ss.toJSONObject()).containsKeys("metadata_policy_crit", "constraints")
        .doesNotContainKey("policy_language_crit");
    assertThat(ss.getTrustChainConstraints())
        .isEqualTo(new TrustChainConstraints(3, List.of(".example.com"), null, null));
  }

  @Test
  void standardClaimNames() {
    assertThat(EntityStatementClaimsSet.getStandardClaimNames())
        .contains("trust_mark_issuers", "metadata_policy_crit", "trust_anchor_hints", "trust_mark_owners")
        .doesNotContain("trust_marks_issuers", "policy_language_crit", "trust_anchor_id");
  }

  static ECKey key(final String kid) {
    try {
      return new ECKeyGenerator(Curve.P_256).keyID(kid).generate();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static Map<String, Object> jwks(final ECKey key) {
    return new JWKSet(key.toPublicJWK()).toJSONObject();
  }

  static Map<String, Object> claims(final String iss, final String sub) {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", iss);
    claims.put("sub", sub);
    claims.put("iat", NOW);
    claims.put("exp", NOW + 3600);
    return claims;
  }

  static Map<String, Object> ec(final String entityId) {
    final Map<String, Object> claims = claims(entityId, entityId);
    claims.put("jwks", jwks(KEY));
    return claims;
  }

  static Map<String, Object> ss() {
    final Map<String, Object> claims = claims(IM, LEAF);
    claims.put("jwks", jwks(KEY));
    return claims;
  }

  static String trustMark() {
    final Map<String, Object> claims = claims(TMI, LEAF);
    claims.put("trust_mark_type", TM_TYPE);
    return sign("trust-mark+jwt", claims);
  }

  static String sign(final String type, final Map<String, Object> claims) {
    try {
      final SignedJWT jwt = new SignedJWT(
          new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType(type)).keyID(KEY.getKeyID()).build(),
          JWTClaimsSet.parse(claims));
      jwt.sign(new ECDSASigner(KEY));
      return jwt.serialize();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

}
