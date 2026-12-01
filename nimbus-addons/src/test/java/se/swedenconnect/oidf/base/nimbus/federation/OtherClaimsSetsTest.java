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

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.IM;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.LEAF;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.NOW;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.OWNER;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.TA;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.TMI;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.TM_TYPE;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.claims;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.ec;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.sign;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.trustMark;

/**
 * Test cases for the trust mark, delegation, status and resolve claims sets, and for {@link TrustChainConstraints},
 * {@link TrustMarkEntry} and {@link TrustMarkOwner}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("deprecation")
class OtherClaimsSetsTest {

  @Test
  void trustMarkClaimsSet() throws Exception {
    final Map<String, Object> claims = claims(TMI, LEAF);
    claims.put("trust_mark_type", TM_TYPE);
    claims.put("logo_uri", "https://tmi.example.com/logo.svg");
    claims.put("ref", "https://tmi.example.com/ref");
    claims.put("delegation", "a.b.c");
    final TrustMarkClaimsSet trustMark = new TrustMarkClaimsSet(JWTClaimsSet.parse(claims));
    assertThat(trustMark.getTrustMarkType()).isEqualTo(TM_TYPE);
    assertThat(trustMark.getID()).isEqualTo(new Identifier(TM_TYPE));
    assertThat(trustMark.getLogoURI()).isEqualTo(URI.create("https://tmi.example.com/logo.svg"));
    assertThat(trustMark.getReference()).isEqualTo(URI.create("https://tmi.example.com/ref"));
    assertThat(trustMark.getDelegation()).isEqualTo("a.b.c");
    assertThat(trustMark.getExpirationTime()).isNotNull();

    claims.remove("exp");
    assertThat(new TrustMarkClaimsSet(JWTClaimsSet.parse(claims)).getExpirationTime()).isNull();
    claims.remove("trust_mark_type");
    claims.put("id", TM_TYPE);
    assertThatThrownBy(() -> new TrustMarkClaimsSet(JWTClaimsSet.parse(claims)))
        .isInstanceOf(ParseException.class).hasMessageContaining("trust_mark_type");
  }

  @Test
  void buildTrustMark() throws Exception {
    final TrustMarkClaimsSet trustMark =
        new TrustMarkClaimsSet(new EntityID(TMI), new EntityID(LEAF), TM_TYPE, new Date(NOW * 1000));
    trustMark.setDelegation("a.b.c");
    assertThat(trustMark.toJSONObject()).containsEntry("trust_mark_type", TM_TYPE).doesNotContainKey("id");
    assertThat(new TrustMarkClaimsSet(trustMark.toJWTClaimsSet()).getDelegation()).isEqualTo("a.b.c");
  }

  @Test
  void delegation() throws Exception {
    final TrustMarkDelegationClaimsSet delegation =
        new TrustMarkDelegationClaimsSet(new EntityID(OWNER), new EntityID(TMI), TM_TYPE, new Date(NOW * 1000));
    delegation.setExpirationTime(new Date((NOW + 60) * 1000));
    delegation.setReference(URI.create("https://owner.example.com/info"));
    final TrustMarkDelegationClaimsSet parsed = new TrustMarkDelegationClaimsSet(delegation.toJWTClaimsSet());
    assertThat(parsed.getIssuer().getValue()).isEqualTo(OWNER);
    assertThat(parsed.getSubject().getValue()).isEqualTo(TMI);
    assertThat(parsed.getTrustMarkType()).isEqualTo(TM_TYPE);
    assertThat(parsed.getExpirationTime()).isEqualTo(new Date((NOW + 60) * 1000));
    assertThat(parsed.getReference()).isEqualTo(URI.create("https://owner.example.com/info"));

    final Map<String, Object> claims = claims(OWNER, TMI);
    assertThatThrownBy(() -> new TrustMarkDelegationClaimsSet(JWTClaimsSet.parse(claims)))
        .isInstanceOf(ParseException.class).hasMessageContaining("trust_mark_type");
  }

  @Test
  void trustMarkStatus() throws Exception {
    final String trustMark = trustMark();
    final TrustMarkStatusClaimsSet status = new TrustMarkStatusClaimsSet(new EntityID(TMI), new Date(NOW * 1000),
        trustMark, TrustMarkStatus.REVOKED);
    final TrustMarkStatusClaimsSet parsed = new TrustMarkStatusClaimsSet(status.toJWTClaimsSet());
    assertThat(parsed.getStatus()).isEqualTo(TrustMarkStatus.REVOKED);
    assertThat(parsed.getTrustMark()).isEqualTo(trustMark);

    final Map<String, Object> claims = claims(TMI, LEAF);
    claims.put("trust_mark", trustMark());
    assertThatThrownBy(() -> new TrustMarkStatusClaimsSet(JWTClaimsSet.parse(claims)))
        .isInstanceOf(ParseException.class).hasMessageContaining("status");
  }

  @Test
  void resolve() throws Exception {
    final String leafEc = sign("entity-statement+jwt", ec(LEAF));
    final Map<String, Object> claims = claims(IM, LEAF);
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "RP")));
    claims.put("trust_chain", List.of(leafEc));
    claims.put("trust_marks", List.of(Map.of("trust_mark_type", TM_TYPE, "trust_mark", trustMark())));
    final ResolveClaimsSet resolve = new ResolveClaimsSet(JWTClaimsSet.parse(claims));
    assertThat(resolve.getMetadata()).containsOnlyKeys("openid_relying_party");
    assertThat(resolve.getTrustChainStatements()).containsExactly(leafEc);
    assertThat(resolve.getTrustMarkEntries()).extracting(TrustMarkEntry::trustMarkType).containsExactly(TM_TYPE);
    assertThat(resolve.getTrustMarks()).extracting(e -> e.getID().getValue()).containsExactly(TM_TYPE);

    for (final String claim : List.of("metadata", "trust_chain")) {
      final Map<String, Object> missing = new LinkedHashMap<>(claims);
      missing.remove(claim);
      assertThatThrownBy(() -> new ResolveClaimsSet(JWTClaimsSet.parse(missing)))
          .isInstanceOf(ParseException.class).hasMessageContaining(claim);
    }

    final ResolveClaimsSet built = new ResolveClaimsSet(new EntityID(IM), new EntityID(LEAF), new Date(NOW * 1000),
        new Date((NOW + 60) * 1000), Map.of("openid_relying_party", Map.of()), List.of(leafEc));
    built.setTrustMarkEntries(List.of(new TrustMarkEntry(TM_TYPE, SignedJWT.parse(trustMark()))));
    assertThat(new ResolveClaimsSet(built.toJWTClaimsSet()).getTrustMarkEntries()).hasSize(1);
  }

  @Test
  void constraints() throws Exception {
    final TrustChainConstraints constraints = TrustChainConstraints.parse(Map.of(
        "max_path_length", 2,
        "naming_constraints", Map.of("permitted", List.of(".example.com"), "excluded", List.of("east.example.com")),
        "allowed_entity_types", List.of("openid_provider"),
        "unknown", "ignored"));
    assertThat(constraints).isEqualTo(new TrustChainConstraints(
        2, List.of(".example.com"), List.of("east.example.com"), List.of("openid_provider")));
    assertThat(TrustChainConstraints.parse(constraints.toMap())).isEqualTo(constraints);
    assertThat(TrustChainConstraints.parse(Map.of())).isEqualTo(new TrustChainConstraints(null, null, null, null));
    assertThat(TrustChainConstraints.parse(Map.of()).toMap()).isEmpty();

    for (final Map<String, Object> invalid : List.of(
        Map.<String, Object>of("max_path_length", -1),
        Map.<String, Object>of("max_path_length", 1.5),
        Map.<String, Object>of("max_path_length", "1"),
        Map.<String, Object>of("naming_constraints", List.of()),
        Map.<String, Object>of("naming_constraints", Map.of("permitted", ".example.com")),
        Map.<String, Object>of("allowed_entity_types", List.of(1)))) {
      assertThatThrownBy(() -> TrustChainConstraints.parse(invalid)).as(invalid.toString())
          .isInstanceOf(ParseException.class);
    }
  }

  @Test
  void registrationPolicyConstraint() throws Exception {
    final TrustChainConstraints constraints = TrustChainConstraints.parse(Map.of("registration_policy", List.of(
        Map.of("policy", List.of("https://example.com/policy/default")),
        Map.of("entity_types", List.of("openid_provider", "oauth_authorization_server"),
            "policy", List.of("https://example.com/policy/1", "https://example.com/policy/2")))));
    final RegistrationPolicyRule all = new RegistrationPolicyRule(
        List.of(URI.create("https://example.com/policy/default")), null);
    final RegistrationPolicyRule providers = new RegistrationPolicyRule(
        List.of(URI.create("https://example.com/policy/1"), URI.create("https://example.com/policy/2")),
        List.of("openid_provider", "oauth_authorization_server"));
    assertThat(constraints.registrationPolicy()).containsExactly(all, providers);
    assertThat(TrustChainConstraints.parse(constraints.toMap())).isEqualTo(constraints);
    assertThat(new TrustChainConstraints(null, null, null, null).registrationPolicy()).isNull();

    assertThat(all.appliesTo(List.of("openid_relying_party"))).isTrue();
    assertThat(providers.appliesTo(List.of("openid_relying_party", "federation_entity"))).isFalse();
    assertThat(providers.appliesTo(List.of("federation_entity", "openid_provider"))).isTrue();
    assertThat(providers.isSatisfiedBy(List.of(URI.create("https://example.com/policy/2")))).isTrue();
    assertThat(providers.isSatisfiedBy(List.of(URI.create("https://example.com/policy/default")))).isFalse();
    assertThat(providers.isSatisfiedBy(null)).isFalse();

    for (final Object invalid : List.of(
        Map.of("policy", List.of("https://example.com/policy/1")),
        List.of(Map.of()),
        List.of(Map.of("policy", List.of())),
        List.of(Map.of("policy", List.of("not a uri"))),
        List.of(Map.of("policy", List.of("https://example.com/policy/1"), "entity_types", List.of())),
        List.of("x"))) {
      assertThatThrownBy(() -> TrustChainConstraints.parse(Map.of("registration_policy", invalid)))
          .as(invalid.toString()).isInstanceOf(ParseException.class);
    }
    assertThatThrownBy(() -> new RegistrationPolicyRule(List.of(), null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new RegistrationPolicyRule(List.of(URI.create("https://example.com/policy/1")),
        List.of())).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void trustMarkEntryAndOwner() throws Exception {
    final TrustMarkEntry entry = TrustMarkEntry.parse(Map.of("trust_mark_type", TM_TYPE, "trust_mark", trustMark()));
    assertThat(TrustMarkEntry.parse(entry.toMap())).isEqualTo(entry);
    assertThatThrownBy(() -> TrustMarkEntry.parse(Map.of("trust_mark_type", TM_TYPE, "trust_mark", "x")))
        .isInstanceOf(ParseException.class);

    final TrustMarkOwner owner = TrustMarkOwner.parse(Map.of("sub", OWNER, "jwks",
        EntityStatementClaimsSetTest.jwks(EntityStatementClaimsSetTest.KEY)));
    assertThat(owner.subject()).isEqualTo(new EntityID(OWNER));
    assertThat(TrustMarkOwner.parse(owner.toMap()).subject()).isEqualTo(new EntityID(OWNER));
    assertThatThrownBy(() -> TrustMarkOwner.parse(Map.of("sub", TA))).isInstanceOf(ParseException.class);
  }

}
