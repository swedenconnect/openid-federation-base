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
package se.swedenconnect.oidf.base.keys;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyRevocation;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.keys.TestCredentials.keys;
import static se.swedenconnect.oidf.base.keys.TestCredentials.rsa;

/**
 * Test cases for {@link CredentialFederationEntityKeys}.
 *
 * @author Martin Lindström
 */
class CredentialFederationEntityKeysTest {

  private static final Instant NOW = Instant.parse("2026-11-25T12:00:00Z");

  private static final Duration DAY = Duration.ofDays(1);

  private static final JOSEObjectType TYPE = new JOSEObjectType("entity-statement+jwt");

  @Test
  void publishedKeys() {
    final PkiCredential current = ec("current", NOW.minus(DAY), NOW.plus(DAY));
    final PkiCredential next = ec("next", NOW.plus(DAY), NOW.plus(DAY.multipliedBy(10)));
    final PkiCredential old = ec("old", NOW.minus(DAY.multipliedBy(10)), NOW.minus(DAY));
    final PkiCredential encryption = ec("enc");
    encryption.getMetadata().setUsage(PkiCredential.Metadata.USAGE_ENCRYPTION);
    final PkiCredential signing = ec("signing");
    signing.getMetadata().setUsage(PkiCredential.Metadata.USAGE_SIGNING);

    final List<JWK> keys = keys(NOW, current, next, old, encryption, signing).getJwkSet().getKeys();
    assertThat(keys).extracting(JWK::getKeyID).containsExactly("current", "next", "signing");
    assertThat(keys).allSatisfy(k -> {
      assertThat(k.isPrivate()).isFalse();
      assertThat(k.getX509CertChain()).isNull();
    });
  }

  @Test
  void historicalKeysExpireWhenNoLongerValidForSigning() {
    // active-to before expires-at
    final PkiCredential retired = ec("retired", NOW.minus(DAY.multipliedBy(10)), NOW.minus(DAY));
    expiresAt(retired, NOW.plus(DAY.multipliedBy(300)));
    // expires-at before active-to
    final PkiCredential expired = ec("expired", NOW.minus(DAY.multipliedBy(10)), NOW.minus(DAY));
    expiresAt(expired, NOW.minus(DAY.multipliedBy(2)));
    // revoked, with neither active-to nor expires-at
    final PkiCredential revoked = ec("revoked");
    revoked.getMetadata().setRevokedAt(NOW.minus(DAY.multipliedBy(3)));
    revoked.getMetadata().setRevocationReason("compromised");
    final PkiCredential current = ec("current");

    final List<JWK> keys = keys(NOW, retired, expired, revoked, current).getHistoricalKeys().getKeys();
    assertThat(keys).extracting(JWK::getKeyID).containsExactly("retired", "expired", "revoked");
    assertThat(keys.get(0).getExpirationTime()).isEqualTo(Date.from(NOW.minus(DAY)));
    assertThat(keys.get(1).getExpirationTime()).isEqualTo(Date.from(NOW.minus(DAY.multipliedBy(2))));
    assertThat(keys.get(2).getExpirationTime()).isEqualTo(Date.from(NOW.minus(DAY.multipliedBy(3))));
    assertThat(keys.get(2).getKeyRevocation().getReason()).isEqualTo(KeyRevocation.Reason.COMPROMISED);
    assertThat(keys).allSatisfy(k -> assertThat(k.isPrivate()).isFalse());
  }

  @Test
  void retiredKeys() throws Exception {
    final PkiCredential old = ec("old", NOW.minus(DAY.multipliedBy(10)), NOW.minus(DAY));
    final JWK retired = retiredKey("retired", NOW.minus(DAY.multipliedBy(100)));

    final CredentialFederationEntityKeys keys = keys(NOW, ec("current"), old).withRetiredKeys(List.of(retired));
    assertThat(keys.getHistoricalKeys().getKeys()).extracting(JWK::getKeyID).containsExactly("old", "retired");
    assertThat(keys.getJwkSet().getKeys()).extracting(JWK::getKeyID).containsExactly("current");
  }

  @Test
  void invalidRetiredKeys() throws Exception {
    final CredentialFederationEntityKeys keys = keys(NOW, ec("current"));
    final ECKey privateKey = new ECKeyGenerator(Curve.P_256).keyID("private")
        .expirationTime(Date.from(NOW)).generate();
    final JWK noExp = new ECKeyGenerator(Curve.P_256).keyID("no-exp").generate().toPublicJWK();
    final JWK noKid = new ECKeyGenerator(Curve.P_256).expirationTime(Date.from(NOW)).generate().toPublicJWK();

    assertThatThrownBy(() -> keys.withRetiredKeys(List.of(privateKey)))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("public");
    assertThatThrownBy(() -> keys.withRetiredKeys(List.of(noExp)))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("exp");
    assertThatThrownBy(() -> keys.withRetiredKeys(List.of(noKid)))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("kid");
    assertThatThrownBy(() -> keys.withRetiredKeys(List.of(retiredKey("current", NOW))))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("current");
    assertThatThrownBy(() -> keys.withRetiredKeys(List.of(retiredKey("a", NOW), retiredKey("a", NOW))))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void credentialAddedWithKidOfRetiredKey() throws Exception {
    final PkiCredentialCollection collection =
        new PkiCredentialCollection(List.of(ec("current")), Clock.fixed(NOW, ZoneOffset.UTC));
    final CredentialFederationEntityKeys keys =
        new CredentialFederationEntityKeys(collection).withRetiredKeys(List.of(retiredKey("old", NOW)));
    collection.addCredential(ec("old", NOW.minus(DAY.multipliedBy(2)), NOW.minus(DAY)));
    assertThatThrownBy(keys::getHistoricalKeys).isInstanceOf(IllegalStateException.class).hasMessageContaining("old");
  }

  @Test
  void signsWithLatestActiveKey() throws Exception {
    final PkiCredential older = ec("older", NOW.minus(DAY.multipliedBy(10)), NOW.plus(DAY));
    final PkiCredential newer = ec("newer", NOW.minus(DAY), NOW.plus(DAY.multipliedBy(10)));
    final CredentialFederationEntityKeys keys = keys(NOW, older, newer);

    final SignedJWT jwt = keys.sign(new JWTClaimsSet.Builder().subject("x").build(), TYPE);
    assertThat(jwt.getHeader().getKeyID()).isEqualTo("newer");
    assertThat(keys.getSigningKeyId()).isEqualTo("newer");
    assertThat(jwt.getHeader().getType()).isEqualTo(TYPE);
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
    final ECKey publicKey = keys.getJwkSet().getKeyByKeyId("newer").toECKey();
    assertThat(jwt.verify(new ECDSAVerifier(publicKey))).isTrue();
  }

  @Test
  void allowedAlgorithms() throws Exception {
    final CredentialFederationEntityKeys keys = keys(NOW, rsa("rsa"));
    assertThat(keys.withAllowedAlgorithms(List.of(JWSAlgorithm.PS256)).getSigningKeyId()).isEqualTo("rsa");
    assertThat(keys.withAllowedAlgorithms(List.of(JWSAlgorithm.ES256)).getSigningKeyId()).isNull();
    assertThat(keys.withAllowedAlgorithms(List.of(JWSAlgorithm.PS256))
        .sign(new JWTClaimsSet.Builder().build(), TYPE).getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.PS256);
    assertThatThrownBy(() -> keys.withAllowedAlgorithms(List.of(JWSAlgorithm.ES256))
        .sign(new JWTClaimsSet.Builder().build(), TYPE)).isInstanceOf(FederationSigningException.class);
    assertThatThrownBy(() -> keys.withAllowedAlgorithms(List.of())).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void preferredAlgorithms() throws Exception {
    final CredentialFederationEntityKeys keys = keys(NOW, ec("ec"), rsa("rsa"));
    final JWTClaimsSet claims = new JWTClaimsSet.Builder().build();
    assertThat(keys.sign(claims, TYPE, List.of(JWSAlgorithm.RS256)).getHeader().getKeyID()).isEqualTo("rsa");
    assertThat(keys.sign(claims, TYPE, List.of(JWSAlgorithm.ES256)).getHeader().getKeyID()).isEqualTo("ec");
    assertThat(keys.sign(claims, TYPE, List.of(JWSAlgorithm.ES512, JWSAlgorithm.PS384)).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.PS384);
    final String defaultKid = keys.sign(claims, TYPE).getHeader().getKeyID();
    assertThat(keys.sign(claims, TYPE, List.of(JWSAlgorithm.ES512)).getHeader().getKeyID()).isEqualTo(defaultKid);
    assertThat(keys.sign(claims, TYPE, List.of()).getHeader().getKeyID()).isEqualTo(defaultKid);

    final CredentialFederationEntityKeys onlyPs256 = keys.withAllowedAlgorithms(List.of(JWSAlgorithm.PS256));
    assertThat(onlyPs256.sign(claims, TYPE, List.of(JWSAlgorithm.ES256)).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.PS256);

    final FederationEntityKeys plain = new FederationEntityKeys() {
      @Override
      public @NonNull JWKSet getJwkSet() {
        return keys.getJwkSet();
      }

      @Override
      public @NonNull JWKSet getHistoricalKeys() {
        return keys.getHistoricalKeys();
      }

      @Override
      public @Nullable String getSigningKeyId() {
        return onlyPs256.getSigningKeyId();
      }

      @Override
      public @NonNull SignedJWT sign(final @NonNull JWTClaimsSet c, final @NonNull JOSEObjectType t)
          throws FederationSigningException {
        return onlyPs256.sign(c, t);
      }
    };
    assertThat(plain.sign(claims, TYPE, List.of(JWSAlgorithm.ES256)).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.PS256);
  }

  @Test
  void noSigningKey() {
    final CredentialFederationEntityKeys keys = keys(NOW, ec("old", NOW.minus(DAY.multipliedBy(2)), NOW.minus(DAY)));
    assertThat(keys.getSigningKeyId()).isNull();
    assertThatThrownBy(() -> keys.sign(new JWTClaimsSet.Builder().build(), TYPE))
        .isInstanceOf(FederationSigningException.class);
  }

  private static void expiresAt(final PkiCredential credential, final Instant expiresAt) {
    credential.getMetadata().getProperties().put(PkiCredential.Metadata.EXPIRES_AT_PROPERTY, expiresAt);
  }

  private static JWK retiredKey(final String kid, final Instant exp) throws Exception {
    return new ECKeyGenerator(Curve.P_256).keyID(kid).expirationTime(Date.from(exp)).generate().toPublicJWK();
  }

}
