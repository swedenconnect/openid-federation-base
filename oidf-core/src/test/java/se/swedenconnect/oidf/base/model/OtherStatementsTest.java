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
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkStatus;

import java.net.URI;
import java.util.Date;
import java.util.List;
import java.util.Map;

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
 * Test cases for {@link TrustMarkJwt}, {@link TrustMarkDelegationJwt}, {@link TrustMarkStatusResponseJwt}
 * and {@link ResolveResponseJwt}.
 *
 * @author Martin Lindström
 */
class OtherStatementsTest {

  private final ECKey key = TestJwts.key("key-1");

  @Test
  void trustMark() throws Exception {
    final Map<String, Object> delegationClaims = TestJwts.claims(OWNER, TMI);
    delegationClaims.remove("exp");
    delegationClaims.put("trust_mark_type", TM_TYPE);
    delegationClaims.put("ref", "https://owner.example.com/info");
    final String delegation = TestJwts.sign("trust-mark-delegation+jwt", this.key, delegationClaims);

    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.remove("exp");
    claims.put("trust_mark_type", TM_TYPE);
    claims.put("logo_uri", "https://tmi.example.com/logo.svg");
    claims.put("ref", "https://tmi.example.com/ref");
    claims.put("delegation", delegation);

    final TrustMarkJwt trustMark = TrustMarkJwt.parse(TestJwts.sign("trust-mark+jwt", this.key, claims));
    assertThat(trustMark.getIssuer()).isEqualTo(new EntityID(TMI));
    assertThat(trustMark.getSubject()).isEqualTo(new EntityID(LEAF));
    assertThat(trustMark.getTrustMarkType()).isEqualTo(TM_TYPE);
    assertThat(trustMark.getIssueTime()).isEqualTo(NOW);
    assertThat(trustMark.getExpirationTime()).isNull();
    assertThat(trustMark.getClaimsSet().getLogoURI()).isEqualTo(URI.create("https://tmi.example.com/logo.svg"));
    assertThat(trustMark.getClaimsSet().getReference()).isEqualTo(URI.create("https://tmi.example.com/ref"));
    assertThat(trustMark.getDelegation().getIssuer()).isEqualTo(new EntityID(OWNER));
    assertThat(trustMark.getDelegation().getSubject()).isEqualTo(new EntityID(TMI));
    assertThat(trustMark.getDelegation().getTrustMarkType()).isEqualTo(TM_TYPE);
    assertThat(trustMark.getDelegation().getClaimsSet().getReference())
        .isEqualTo(URI.create("https://owner.example.com/info"));
    assertThat(trustMark.getDelegation().getExpirationTime()).isNull();
  }

  @Test
  void invalidTrustMark() {
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    assertThatThrownBy(() -> TrustMarkJwt.parse(TestJwts.sign("trust-mark+jwt", this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("trust_mark_type");
    claims.put("trust_mark_type", TM_TYPE);
    assertThatThrownBy(() -> TrustMarkJwt.parse(TestJwts.sign("entity-statement+jwt", this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("typ");
    claims.put("delegation", TestJwts.sign("trust-mark+jwt", this.key, claims));
    assertThatThrownBy(() -> TrustMarkJwt.parse(TestJwts.sign("trust-mark+jwt", this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("typ");
  }

  @Test
  void trustMarkStatusResponse() throws Exception {
    final Map<String, Object> tmClaims = TestJwts.claims(TMI, LEAF);
    tmClaims.put("trust_mark_type", TM_TYPE);
    final String trustMark = TestJwts.sign("trust-mark+jwt", this.key, tmClaims);

    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.remove("sub");
    claims.remove("exp");
    claims.put("trust_mark", trustMark);
    claims.put("status", "active");
    final TrustMarkStatusResponseJwt response =
        TrustMarkStatusResponseJwt.parse(TestJwts.sign("trust-mark-status-response+jwt", this.key, claims));
    assertThat(response.getIssuer()).isEqualTo(new EntityID(TMI));
    assertThat(response.getStatus()).isEqualTo(TrustMarkStatus.ACTIVE);
    assertThat(response.getTrustMark().getTrustMarkType()).isEqualTo(TM_TYPE);
    assertThat(response.getExpirationTime()).isNull();

    claims.put("status", "suspended");
    assertThat(TrustMarkStatusResponseJwt.parse(TestJwts.sign("trust-mark-status-response+jwt", this.key, claims))
        .getStatus()).isEqualTo(new TrustMarkStatus("suspended"));

    claims.remove("status");
    assertThatThrownBy(() -> TrustMarkStatusResponseJwt.parse(
        TestJwts.sign("trust-mark-status-response+jwt", this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("status");
  }

  @Test
  void historicalKeys() throws Exception {
    final Map<String, Object> claims = TestJwts.historicalKeys(TA);
    final HistoricalKeysJwt historicalKeys = HistoricalKeysJwt.parse(TestJwts.sign("jwk-set+jwt", this.key, claims));
    assertThat(historicalKeys.getIssuer()).isEqualTo(new EntityID(TA));
    assertThat(historicalKeys.getIssueTime()).isEqualTo(NOW);
    assertThat(historicalKeys.getExpirationTime()).isNull();
    assertThat(historicalKeys.getKeys().getKeys()).singleElement()
        .satisfies(k -> assertThat(k.getExpirationTime()).isEqualTo(Date.from(NOW.minusSeconds(3600))));

    assertThatThrownBy(() -> HistoricalKeysJwt.parse(TestJwts.sign("JWT", this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("typ");
    claims.put("iss", "http://ta.example.com");
    assertThatThrownBy(() -> HistoricalKeysJwt.parse(TestJwts.sign("jwk-set+jwt", this.key, claims)))
        .isInstanceOf(FederationValidationException.class);
    claims.put("iss", TA);
    claims.remove("keys");
    assertThatThrownBy(() -> HistoricalKeysJwt.parse(TestJwts.sign("jwk-set+jwt", this.key, claims)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("keys");
  }

  @Test
  void resolvedEntity() throws Exception {
    final ECKey leafKey = TestJwts.key("leaf-1");
    final String leafEc = TestJwts.sign("entity-statement+jwt", leafKey, TestJwts.entityConfiguration(LEAF, leafKey));
    final Map<String, Object> ssClaims = TestJwts.claims(TA, LEAF);
    ssClaims.put("jwks", TestJwts.jwks(leafKey));
    final String ss = TestJwts.sign("entity-statement+jwt", this.key, ssClaims);
    final String taEc = TestJwts.sign("entity-statement+jwt", this.key, TestJwts.entityConfiguration(TA, this.key));
    final ECKey resolverKey = TestJwts.key("resolver-1");
    final String resolverEc =
        TestJwts.sign("entity-statement+jwt", resolverKey, TestJwts.entityConfiguration(IM, resolverKey));
    final Map<String, Object> tmClaims = TestJwts.claims(TMI, LEAF);
    tmClaims.put("trust_mark_type", TM_TYPE);
    final String trustMark = TestJwts.sign("trust-mark+jwt", this.key, tmClaims);

    final Map<String, Object> claims = TestJwts.claims(IM, LEAF);
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "RP")));
    claims.put("trust_chain", List.of(leafEc, ss, taEc));
    claims.put("trust_marks", List.of(Map.of("trust_mark_type", TM_TYPE, "trust_mark", trustMark)));
    final String jwt = TestJwts.sign(ResolveResponseJwt.TYPE, "resolver-1", resolverKey, claims,
        List.of(resolverEc, taEc));

    final ResolveResponseJwt resolved = ResolveResponseJwt.parse(jwt);
    assertThat(resolved.getIssuer()).isEqualTo(new EntityID(IM));
    assertThat(resolved.getSubject()).isEqualTo(new EntityID(LEAF));
    assertThat(resolved.getExpirationTime()).isEqualTo(NOW.plusSeconds(3600));
    assertThat(resolved.getMetadata("openid_relying_party")).containsEntry("client_name", "RP");
    assertThat(resolved.getClaimsSet().getMetadata()).containsOnlyKeys("openid_relying_party");
    assertThat(resolved.getTrustChain()).extracting(EntityStatementJwt::getIssuer)
        .containsExactly(new EntityID(LEAF), new EntityID(TA), new EntityID(TA));
    assertThat(resolved.getTrustMarks()).hasSize(1);
    assertThat(resolved.getHeaderTrustChain()).extracting(EntityStatementJwt::getSubject)
        .containsExactly(new EntityID(IM), new EntityID(TA));

    for (final String claim : List.of("metadata", "trust_chain", "exp", "sub")) {
      final Map<String, Object> missing = new java.util.LinkedHashMap<>(claims);
      missing.remove(claim);
      assertThatThrownBy(() -> ResolveResponseJwt.parse(TestJwts.sign("resolve-response+jwt", resolverKey, missing)))
          .isInstanceOf(FederationValidationException.class).hasMessageContaining(claim);
    }
    claims.put("trust_chain", List.of());
    assertThatThrownBy(() -> ResolveResponseJwt.parse(TestJwts.sign("resolve-response+jwt", resolverKey, claims)))
        .isInstanceOf(FederationValidationException.class);
  }

}
