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
package se.swedenconnect.oidf.base.trust;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.security.KeyPairGenerator;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;

/**
 * Test cases for {@link TrustedEntity}.
 *
 * @author Martin Lindström
 */
class TrustedEntityTest {

  private static final String TA = "https://ta.example.com";

  @Test
  void keysFromAllSources() throws Exception {
    final ECKey jwk = new ECKeyGenerator(Curve.P_256).keyID("jwk-1").generate();
    final RSAKey rsa = new RSAKeyGenerator(2048).generate();

    final TrustedEntity trusted = TrustedEntity.builder(id(TA))
        .jwkSet(new JWKSet(jwk.toPublicJWK()))
        .certificate("cert-1", certificate())
        .publicKey("rsa-1", rsa.toRSAPublicKey())
        .build();

    assertThat(trusted.getEntityId()).isEqualTo(id(TA));
    assertThat(trusted.getKeys().getKeys()).extracting(JWK::getKeyID).containsExactly("jwk-1", "cert-1", "rsa-1");
    assertThat(trusted.getKeys().getKeyByKeyId("cert-1").getX509CertChain()).hasSize(1);
    assertThat(trusted.getKeys().getKeys()).noneMatch(JWK::isPrivate);
    assertThat(trusted.toString()).contains(TA, "cert-1");
  }

  @Test
  void ecPublicKey() throws Exception {
    final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(384);
    final TrustedEntity trusted =
        TrustedEntity.builder(id(TA)).publicKey("ec-1", generator.generateKeyPair().getPublic()).build();
    assertThat(((ECKey) trusted.getKeys().getKeyByKeyId("ec-1")).getCurve()).isEqualTo(Curve.P_384);
  }

  @Test
  void rejectedKeys() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("k").generate();
    assertThatThrownBy(() -> new TrustedEntity(id(TA), new JWKSet(key)))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("private");
    assertThatThrownBy(() -> new TrustedEntity(id(TA),
        new JWKSet(new OctetSequenceKeyGenerator(256).keyID("s").generate())))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("only RSA and EC");
    assertThatThrownBy(() -> new TrustedEntity(id(TA),
        new JWKSet(new ECKeyGenerator(Curve.P_256).generate().toPublicJWK())))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("no kid");
    assertThatThrownBy(() -> TrustedEntity.builder(id(TA)).jwk(key.toPublicJWK()).jwk(key.toPublicJWK()).build())
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("twice");
    assertThatThrownBy(() -> TrustedEntity.builder(id(TA)).build())
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("at least one key");
    assertThatThrownBy(() -> TrustedEntity.builder(id(TA)).certificate(" ", certificate()))
        .isInstanceOf(IllegalArgumentException.class);
    //noinspection HttpUrlsUsage
    assertThatThrownBy(() -> TrustedEntity.builder(id("http://ta.example.com")))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private static X509Certificate certificate() throws Exception {
    try (InputStream in = TrustedEntityTest.class.getResourceAsStream("/trust-anchor.crt")) {
      return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
    }
  }

}
