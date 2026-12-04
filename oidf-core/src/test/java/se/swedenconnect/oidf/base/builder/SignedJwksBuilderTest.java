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
package se.swedenconnect.oidf.base.builder;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.HistoricalKeysJwt;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;
import se.swedenconnect.oidf.base.model.TestJwts;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.CLOCK;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.LEAF;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.NOW;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.keys.TestCredentials.keys;
import static se.swedenconnect.oidf.base.keys.TestCredentials.rsa;

/**
 * Test cases for {@link SignedJwksBuilder}, {@link SignedJwksJwt} and the verification of a signed JWK Set.
 *
 * @author Martin Lindström
 */
class SignedJwksBuilderTest {

  private final CredentialFederationEntityKeys keys = keys(NOW, ec("fed-1"));

  private final FederationJwtVerifier verifier = new FederationJwtVerifier(CLOCK);

  private final ECKey rpKey = TestJwts.key("rp-1");

  @Test
  void buildParseAndVerify() throws Exception {
    final SignedJwksJwt jwks = this.signed(new SignedJwksBuilder(LEAF, new JWKSet(this.rpKey))
        .clockSettings(CLOCK)
        .lifetime(Duration.ofDays(1))
        );
    assertThat(jwks.getIssuer()).isEqualTo(LEAF);
    assertThat(jwks.getSubject()).isEqualTo(LEAF);
    assertThat(jwks.getKeyId()).isEqualTo("fed-1");
    assertThat(jwks.getSignedJWT().getHeader().getType()).isEqualTo(SignedJwksJwt.TYPE);
    assertThat(jwks.getIssueTime()).isEqualTo(NOW);
    assertThat(jwks.getExpirationTime()).isEqualTo(NOW.plus(Duration.ofDays(1)));
    assertThat(jwks.getKeys().getKeys()).hasSize(1).allMatch(k -> !k.isPrivate());
    assertThat(jwks.getClaimsSet().getKeys().getKeyByKeyId("rp-1")).isNotNull();

    final SignedJwksJwt parsed = SignedJwksJwt.parse(jwks.serialize());
    this.verifier.verifySignedJwks(parsed, LEAF, this.keys.getJwkSet());
    assertThatThrownBy(() -> HistoricalKeysJwt.parse(jwks.serialize()))
        .isInstanceOf(FederationValidationException.class);
  }

  @Test
  void fromCredentials() throws Exception {
    final SignedJwksJwt jwks = this.signed(new SignedJwksBuilder(LEAF, List.of(ec("sig-1"), rsa("sig-2")), null)
        .clockSettings(CLOCK)
        .expirationTime(NOW.plusSeconds(60))
        );
    assertThat(jwks.getKeys().getKeys()).extracting(JWK::getKeyID).containsExactly("sig-1", "sig-2");
    assertThat(jwks.getKeys().getKeys()).allMatch(k -> k.getX509CertChain() == null && !k.isPrivate());
    assertThat(jwks.getExpirationTime()).isEqualTo(NOW.plusSeconds(60));
    assertThat(this.signed(new SignedJwksBuilder(LEAF, new JWKSet(this.rpKey)).clockSettings(CLOCK))
        .getExpirationTime()).isNull();
  }

  @Test
  void builderChecks() {
    assertThatThrownBy(() -> new SignedJwksBuilder(LEAF, new JWKSet(this.rpKey)).lifetime(Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.signed(new SignedJwksBuilder(LEAF, new JWKSet(this.rpKey)).clockSettings(CLOCK)
        .expirationTime(NOW))).isInstanceOf(IllegalStateException.class);
    final JWKSet mixed = new JWKSet(List.of(new ECKey.Builder(TestJwts.key("enc-1")).keyUse(KeyUse.ENCRYPTION).build(),
        this.rpKey));
    assertThatThrownBy(() -> this.signed(new SignedJwksBuilder(LEAF, mixed)))
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("use");
    assertThatThrownBy(() -> new SignedJwksBuilder(LEAF, new JWKSet(this.rpKey)).claim("keys", "x"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void verification() throws Exception {
    final SignedJwksJwt jwks = this.signed(new SignedJwksBuilder(LEAF, new JWKSet(this.rpKey)).clockSettings(CLOCK)
        .lifetime(Duration.ofHours(1)));

    assertThatThrownBy(() -> this.verifier.verifySignedJwks(jwks, new EntityID("https://other.example.com"),
        this.keys.getJwkSet())).isInstanceOf(FederationValidationException.class).hasMessageContaining("sub");
    assertThatThrownBy(() -> this.verifier.verifySignedJwks(jwks, LEAF, keys(NOW, ec("fed-1")).getJwkSet()))
        .isInstanceOf(FederationValidationException.class);
    final FederationJwtVerifier later =
        new FederationJwtVerifier(CLOCK.withClock(Clock.fixed(NOW.plus(Duration.ofHours(2)),
            ZoneOffset.UTC)));
    assertThatThrownBy(() -> later.verifySignedJwks(jwks, LEAF, this.keys.getJwkSet()))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("Expired");
  }

  @Test
  void otherIssuerAndNoTimes() throws Exception {
    final ECKey federationKey = TestJwts.key("fed-x");
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", "https://operator.example.com");
    claims.put("sub", LEAF.getValue());
    claims.put("keys", new JWKSet(this.rpKey).toJSONObject(true).get("keys"));
    final SignedJwksJwt jwks = SignedJwksJwt.parse(TestJwts.sign("jwk-set+jwt", federationKey, claims));
    assertThat(jwks.getIssueTime()).isNull();
    assertThat(jwks.getExpirationTime()).isNull();
    this.verifier.verifySignedJwks(jwks, LEAF, new JWKSet(federationKey.toPublicJWK()));

    claims.put("iat", Instant.parse("2100-01-01T00:00:00Z").getEpochSecond());
    final SignedJwksJwt future = SignedJwksJwt.parse(TestJwts.sign("jwk-set+jwt", federationKey, claims));
    assertThatThrownBy(() -> this.verifier.verifySignedJwks(future, LEAF, new JWKSet(federationKey.toPublicJWK())))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("future");

    assertThatThrownBy(() -> SignedJwksJwt.parse(TestJwts.sign("entity-statement+jwt", federationKey, claims)))
        .isInstanceOf(FederationValidationException.class);
  }

  private SignedJwksJwt signed(final SignedJwksBuilder builder) throws Exception {
    return new FederationStatementSigner(this.keys).sign(builder.build());
  }

  @Test
  void keyUse() throws Exception {
    final ECKey enc = new ECKey.Builder(TestJwts.key("enc-1")).keyUse(KeyUse.ENCRYPTION).build();
    final ECKey sig = new ECKey.Builder(TestJwts.key("sig-1")).keyUse(KeyUse.SIGNATURE).build();
    FederationJwtVerifier.checkKeyUse(new JWKSet(List.of(enc, sig)));
    FederationJwtVerifier.checkKeyUse(new JWKSet(List.of(this.rpKey, TestJwts.key("rp-2"))));
    assertThatThrownBy(() -> FederationJwtVerifier.checkKeyUse(new JWKSet(List.of(enc, this.rpKey))))
        .isInstanceOf(FederationValidationException.class);
  }

}
