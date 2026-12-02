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

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.LEAF;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.NOW;

/**
 * Test cases for {@link SignedJwksClaimsSet}.
 *
 * @author Martin Lindström
 */
class SignedJwksClaimsSetTest {

  @Test
  void parse() throws Exception {
    final Map<String, Object> claims = this.claims();
    claims.put("iat", NOW);
    claims.put("exp", NOW + 3600);
    final SignedJwksClaimsSet claimsSet = new SignedJwksClaimsSet(JWTClaimsSet.parse(claims));
    assertThat(claimsSet.getSubjectEntityId()).isEqualTo(new EntityID(LEAF));
    assertThat(claimsSet.getKeys().getKeys()).hasSize(2);
    assertThat(claimsSet.getIssueTime()).isEqualTo(new Date(NOW * 1000));

    final SignedJwksClaimsSet withoutTimes = new SignedJwksClaimsSet(JWTClaimsSet.parse(this.claims()));
    assertThat(withoutTimes.getIssueTime()).isNull();
    assertThat(withoutTimes.getDateClaim("exp")).isNull();
  }

  @Test
  void build() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("rp-1").generate();
    final SignedJwksClaimsSet claimsSet = new SignedJwksClaimsSet(new EntityID(LEAF), new EntityID(LEAF),
        new Date(NOW * 1000), null, new JWKSet(key));
    final SignedJwksClaimsSet parsed = new SignedJwksClaimsSet(claimsSet.toJWTClaimsSet());
    assertThat(parsed.getKeys().getKeys().getFirst().isPrivate()).isFalse();
    assertThat(parsed.getDateClaim("exp")).isNull();

    final SignedJwksClaimsSet withExp = new SignedJwksClaimsSet(new EntityID(LEAF), new EntityID(LEAF), null,
        new Date((NOW + 60) * 1000), new JWKSet(key));
    assertThat(withExp.getIssueTime()).isNull();
    assertThat(withExp.getDateClaim("exp")).isEqualTo(new Date((NOW + 60) * 1000));
  }

  @Test
  void invalid() throws Exception {
    for (final String claim : List.of("iss", "sub", "keys")) {
      final Map<String, Object> claims = this.claims();
      claims.remove(claim);
      assertThatThrownBy(() -> new SignedJwksClaimsSet(JWTClaimsSet.parse(claims)))
          .isInstanceOf(ParseException.class);
    }
    final Map<String, Object> notArray = this.claims();
    notArray.put("keys", "x");
    assertThatThrownBy(() -> new SignedJwksClaimsSet(JWTClaimsSet.parse(notArray)))
        .isInstanceOf(ParseException.class);

    final Map<String, Object> privateKey = this.claims();
    privateKey.put("keys", List.of(new ECKeyGenerator(Curve.P_256).keyID("x").generate().toJSONObject()));
    assertThatThrownBy(() -> new SignedJwksClaimsSet(JWTClaimsSet.parse(privateKey)))
        .isInstanceOf(ParseException.class).hasMessageContaining("private");

    final Map<String, Object> invalidKey = this.claims();
    invalidKey.put("keys", List.of(Map.of("kty", "EC", "crv", "P-256", "x", "invalid")));
    assertThatThrownBy(() -> new SignedJwksClaimsSet(JWTClaimsSet.parse(invalidKey)))
        .isInstanceOf(ParseException.class);
  }

  private Map<String, Object> claims() throws Exception {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", LEAF);
    claims.put("sub", LEAF);
    final List<Object> keys = new ArrayList<>();
    keys.add(new ECKeyGenerator(Curve.P_256).keyID("rp-1").generate().toPublicJWK().toJSONObject());
    keys.add(new ECKeyGenerator(Curve.P_256).generate().toPublicJWK().toJSONObject());
    claims.put("keys", keys);
    return claims;
  }

}
