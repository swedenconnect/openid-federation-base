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
package se.swedenconnect.oidf.base.client.auth;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.keys.TestCredentials;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link PrivateKeyJwtAuthentication}, {@link ClientAuthentication} and
 * {@link ClientAuthenticationCallback}.
 *
 * @author Martin Lindström
 */
class PrivateKeyJwtAuthenticationTest {

  private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

  private static final EntityID RP = new EntityID("https://rp.example.com");

  private static final EntityID TA = new EntityID("https://ta.example.com");

  private final CredentialFederationEntityKeys keys =
      TestCredentials.keys(NOW, TestCredentials.ec("ec"), TestCredentials.rsa("rsa"));

  private final PrivateKeyJwtAuthentication authentication = new PrivateKeyJwtAuthentication(RP, this.keys,
      Duration.ofSeconds(30), ClockSettings.defaults().withClock(Clock.fixed(NOW, ZoneOffset.UTC)));

  @Test
  void assertion() throws Exception {
    final ClientAuthentication result = this.authentication.authenticate(this.request(List.of("private_key_jwt"),
        List.of(JWSAlgorithm.RS256))).orElseThrow();
    assertThat(result.getMethod()).isEqualTo(PrivateKeyJwtAuthentication.METHOD);
    assertThat(result.getHeaders()).isEmpty();
    assertThat(result.getParameters())
        .containsEntry("client_assertion_type", PrivateKeyJwtAuthentication.ASSERTION_TYPE);
    assertThat(result.toString()).contains("private_key_jwt").doesNotContain("eyJ");

    final SignedJWT assertion = SignedJWT.parse(result.getParameters().get("client_assertion"));
    assertThat(assertion.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
    assertThat(assertion.getHeader().getKeyID()).isEqualTo("rsa");
    assertThat(assertion.getHeader().getType()).isEqualTo(JOSEObjectType.JWT);
    assertThat(assertion.verify(new RSASSAVerifier((RSAKey) this.keys.getJwkSet().getKeyByKeyId("rsa")))).isTrue();
    final JWTClaimsSet claims = assertion.getJWTClaimsSet();
    assertThat(claims.getIssuer()).isEqualTo(RP.getValue());
    assertThat(claims.getSubject()).isEqualTo(RP.getValue());
    assertThat(claims.getAudience()).containsExactly(TA.getValue());
    assertThat(claims.getJWTID()).isNotBlank();
    assertThat(claims.getIssueTime().toInstant()).isEqualTo(NOW);
    assertThat(claims.getExpirationTime().toInstant()).isEqualTo(NOW.plusSeconds(30));

    final String other = this.authentication.create(this.request(List.of("x"), List.of()))
        .getParameters().get("client_assertion");
    assertThat(SignedJWT.parse(other).getJWTClaimsSet().getJWTID()).isNotEqualTo(claims.getJWTID());
  }

  @Test
  void declinesOtherMethods() throws Exception {
    assertThat(this.authentication.authenticate(this.request(List.of("client_secret_basic"), List.of()))).isEmpty();
    assertThat(ClientAuthenticationCallback.none().authenticate(this.request(List.of("private_key_jwt"), List.of())))
        .isEqualTo(Optional.empty());
  }

  @Test
  void checks() {
    assertThatThrownBy(() -> new PrivateKeyJwtAuthentication(new EntityID("http://rp.example.com"), this.keys, null,
        null)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new PrivateKeyJwtAuthentication(RP, this.keys, Duration.ZERO, null))
        .isInstanceOf(IllegalArgumentException.class);
    final ClientAuthentication empty = new ClientAuthentication("m", null, null);
    assertThat(empty.getHeaders()).isEmpty();
    assertThat(empty.getParameters()).isEmpty();
  }

  private ClientAuthenticationRequest request(final List<String> methods, final List<JWSAlgorithm> algorithms) {
    return new ClientAuthenticationRequest(FederationEndpoint.FETCH, URI.create(TA.getValue() + "/fetch"), TA, methods,
        algorithms);
  }

}
