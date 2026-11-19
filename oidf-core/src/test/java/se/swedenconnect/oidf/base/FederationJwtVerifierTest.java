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
package se.swedenconnect.oidf.base;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.model.TestJwts;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.model.TestJwts.IM;
import static se.swedenconnect.oidf.base.model.TestJwts.LEAF;
import static se.swedenconnect.oidf.base.model.TestJwts.NOW;
import static se.swedenconnect.oidf.base.model.TestJwts.OWNER;
import static se.swedenconnect.oidf.base.model.TestJwts.TMI;
import static se.swedenconnect.oidf.base.model.TestJwts.TM_TYPE;

/**
 * Test cases for {@link FederationJwtVerifier}.
 *
 * @author Martin Lindström
 */
class FederationJwtVerifierTest {

  private static final EntityID LEAF_ID = new EntityID(LEAF);
  private static final EntityID TMI_ID = new EntityID(TMI);

  private final ECKey key = TestJwts.key("key-1");
  private final ECKey tmiKey = TestJwts.key("tmi-1");
  private final ECKey ownerKey = TestJwts.key("owner-1");
  private final TrustMarkOwner owner = new TrustMarkOwner(new EntityID(OWNER), new JWKSet(this.ownerKey.toPublicJWK()));

  private final FederationJwtVerifier verifier = verifierAt(NOW);

  @Test
  void validSignatureAndTime() throws Exception {
    final EntityConfigurationJwt ec = this.ec(TestJwts.entityConfiguration(LEAF, this.key));
    assertThatNoException().isThrownBy(() -> this.verifier.verify(ec, new JWKSet(this.key.toPublicJWK())));
    assertThatNoException().isThrownBy(() -> this.verifier.verifyEntityConfiguration(ec));
  }

  @Test
  void rsaKey() throws Exception {
    final RSAKey rsaKey = new RSAKeyGenerator(2048).keyID("rsa-1").generate();
    final SignedJWT jwt = new SignedJWT(
        new JWSHeader.Builder(JWSAlgorithm.RS256).type(EntityStatementJwt.TYPE).keyID("rsa-1").build(),
        new JWTClaimsSet.Builder().issuer(LEAF).subject(LEAF).issueTime(Date.from(NOW))
            .expirationTime(Date.from(NOW.plusSeconds(60)))
            .claim("jwks", new JWKSet(rsaKey.toPublicJWK()).toJSONObject()).build());
    jwt.sign(new RSASSASigner(rsaKey));
    assertThatNoException().isThrownBy(
        () -> this.verifier.verifyEntityConfiguration(EntityConfigurationJwt.parse(jwt.serialize())));
  }

  @Test
  void invalidSignature() throws Exception {
    final EntityConfigurationJwt ec = this.ec(TestJwts.entityConfiguration(LEAF, this.key));
    final ECKey sameKidOtherKey = TestJwts.key("key-1");
    assertThatThrownBy(() -> this.verifier.verify(ec, new JWKSet(sameKidOtherKey.toPublicJWK())))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("signature");
    assertThatThrownBy(() -> this.verifier.verify(ec, new JWKSet(TestJwts.key("key-2").toPublicJWK())))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("No key");
    final OctetSequenceKey secret = new OctetSequenceKeyGenerator(256).keyID("key-1").generate();
    assertThatThrownBy(() -> this.verifier.verify(ec, new JWKSet(secret)))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("asymmetric");
  }

  @Test
  void entityConfigurationSignedWithOtherKey() throws Exception {
    final Map<String, Object> claims = TestJwts.entityConfiguration(LEAF, TestJwts.key("other"));
    final EntityConfigurationJwt ec =
        EntityConfigurationJwt.parse(TestJwts.sign("entity-statement+jwt", this.key, claims));
    assertThatThrownBy(() -> this.verifier.verifyEntityConfiguration(ec))
        .isInstanceOf(FederationValidationException.class);
  }

  @Test
  void timeChecksWithClockSkew() throws Exception {
    final EntityConfigurationJwt ec = this.ec(TestJwts.entityConfiguration(LEAF, this.key));
    final JWKSet keys = new JWKSet(this.key.toPublicJWK());

    // iat is NOW, so 15 seconds earlier is allowed by the clock skew, but not 16
    assertThatNoException().isThrownBy(() -> verifierAt(NOW.minusSeconds(15)).verify(ec, keys));
    assertThatThrownBy(() -> verifierAt(NOW.minusSeconds(16)).verify(ec, keys))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("future");

    // exp is NOW + 3600
    assertThatNoException().isThrownBy(() -> verifierAt(NOW.plusSeconds(3615)).verify(ec, keys));
    assertThatThrownBy(() -> verifierAt(NOW.plusSeconds(3616)).verify(ec, keys))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("Expired");
  }

  @Test
  void trustMarkWithoutExpirationDoesNotExpire() throws Exception {
    final Map<String, Object> claims = this.trustMarkClaims();
    claims.remove("exp");
    final TrustMarkJwt trustMark = TrustMarkJwt.parse(TestJwts.sign("trust-mark+jwt", this.tmiKey, claims));
    assertThatNoException().isThrownBy(() -> verifierAt(NOW.plusSeconds(10_000_000))
        .verifyTrustMark(trustMark, LEAF_ID, TMI_ID, this.tmiKeys(), null));
  }

  @Test
  void trustMark() throws Exception {
    final TrustMarkJwt trustMark = this.trustMark(this.trustMarkClaims());
    assertThatNoException().isThrownBy(
        () -> this.verifier.verifyTrustMark(trustMark, LEAF_ID, TMI_ID, this.tmiKeys(), null));
    assertThatThrownBy(() -> this.verifier.verifyTrustMark(trustMark, new EntityID(IM), TMI_ID, this.tmiKeys(), null))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("sub");
    assertThatThrownBy(() -> this.verifier.verifyTrustMark(trustMark, LEAF_ID, new EntityID(IM), this.tmiKeys(), null))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("iss");
    assertThatThrownBy(() -> this.verifier.verifyTrustMark(
        trustMark, LEAF_ID, TMI_ID, new JWKSet(this.key.toPublicJWK()), null))
        .isInstanceOf(FederationValidationException.class);
  }

  @Test
  void trustMarkWithOwnerRequiresDelegation() throws Exception {
    final TrustMarkJwt trustMark = this.trustMark(this.trustMarkClaims());
    assertThatThrownBy(() -> this.verifier.verifyTrustMark(trustMark, LEAF_ID, TMI_ID, this.tmiKeys(), this.owner))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("no delegation");
  }

  @Test
  void delegation() throws Exception {
    final TrustMarkJwt trustMark = this.delegatedTrustMark(this.delegationClaims(), this.ownerKey);
    assertThatNoException().isThrownBy(
        () -> this.verifier.verifyTrustMark(trustMark, LEAF_ID, TMI_ID, this.tmiKeys(), this.owner));
    assertThatThrownBy(() -> this.verifier.verifyTrustMark(trustMark, LEAF_ID, TMI_ID, this.tmiKeys(), null))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("no owner");
  }

  @Test
  void invalidDelegation() throws Exception {
    final Map<String, Object> wrongIssuer = this.delegationClaims();
    wrongIssuer.put("iss", IM);
    final Map<String, Object> wrongSubject = this.delegationClaims();
    wrongSubject.put("sub", IM);
    final Map<String, Object> wrongType = this.delegationClaims();
    wrongType.put("trust_mark_type", "https://other");
    final Map<String, Object> expired = this.delegationClaims();
    expired.put("exp", NOW.minusSeconds(60).getEpochSecond());

    for (final Map<String, Object> claims : new Map[] { wrongIssuer, wrongSubject, wrongType, expired }) {
      final TrustMarkJwt trustMark = this.delegatedTrustMark(claims, this.ownerKey);
      assertThatThrownBy(() -> this.verifier.verifyTrustMark(trustMark, LEAF_ID, TMI_ID, this.tmiKeys(), this.owner))
          .as(claims.toString())
          .isInstanceOf(FederationValidationException.class);
    }
    final TrustMarkJwt notSignedByOwner = this.delegatedTrustMark(this.delegationClaims(), TestJwts.key("owner-1"));
    assertThatThrownBy(
        () -> this.verifier.verifyTrustMark(notSignedByOwner, LEAF_ID, TMI_ID, this.tmiKeys(), this.owner))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("signature");
  }

  private static FederationJwtVerifier verifierAt(final Instant now) {
    return new FederationJwtVerifier(ClockSettings.defaults().withClock(Clock.fixed(now, ZoneOffset.UTC)));
  }

  private EntityConfigurationJwt ec(final Map<String, Object> claims) throws Exception {
    return EntityConfigurationJwt.parse(TestJwts.sign("entity-statement+jwt", this.key, claims));
  }

  private JWKSet tmiKeys() {
    return new JWKSet(this.tmiKey.toPublicJWK());
  }

  private Map<String, Object> trustMarkClaims() {
    final Map<String, Object> claims = TestJwts.claims(TMI, LEAF);
    claims.put("trust_mark_type", TM_TYPE);
    return claims;
  }

  private Map<String, Object> delegationClaims() {
    final Map<String, Object> claims = TestJwts.claims(OWNER, TMI);
    claims.put("trust_mark_type", TM_TYPE);
    return claims;
  }

  private TrustMarkJwt trustMark(final Map<String, Object> claims) throws Exception {
    return TrustMarkJwt.parse(TestJwts.sign("trust-mark+jwt", this.tmiKey, claims));
  }

  private TrustMarkJwt delegatedTrustMark(final Map<String, Object> delegationClaims, final ECKey delegationKey)
      throws Exception {
    final Map<String, Object> claims = this.trustMarkClaims();
    claims.put("delegation", TestJwts.sign("trust-mark-delegation+jwt", delegationKey, delegationClaims));
    return this.trustMark(claims);
  }

}
