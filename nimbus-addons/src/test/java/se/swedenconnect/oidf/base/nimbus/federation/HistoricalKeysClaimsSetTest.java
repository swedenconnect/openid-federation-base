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
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyRevocation;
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
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.NOW;
import static se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSetTest.TA;

/**
 * Test cases for {@link HistoricalKeysClaimsSet}.
 *
 * @author Martin Lindström
 */
class HistoricalKeysClaimsSetTest {

  @Test
  void parse() throws Exception {
    final Map<String, Object> expired = this.key("old-1");
    expired.put("iat", NOW - 7200);
    expired.put("exp", NOW - 3600);
    final Map<String, Object> revoked = this.key("old-2");
    revoked.put("exp", NOW - 60);
    revoked.put("nbf", NOW - 9000);
    revoked.put("revoked", Map.of("revoked_at", NOW - 1800, "reason", "compromised"));
    final Map<String, Object> otherReason = this.key("old-3");
    otherReason.put("exp", NOW - 60);
    otherReason.put("revoked", Map.of("revoked_at", NOW - 1800, "reason", "lost"));

    final HistoricalKeysClaimsSet claimsSet =
        new HistoricalKeysClaimsSet(JWTClaimsSet.parse(this.claims(List.of(expired, revoked, otherReason))));
    assertThat(claimsSet.getIssuer().getValue()).isEqualTo(TA);
    final List<JWK> keys = claimsSet.getKeys().getKeys();
    assertThat(keys).extracting(JWK::getKeyID).containsExactly("old-1", "old-2", "old-3");

    assertThat(keys.getFirst().getIssueTime()).isEqualTo(new Date((NOW - 7200) * 1000));
    assertThat(keys.getFirst().getExpirationTime()).isEqualTo(new Date((NOW - 3600) * 1000));
    assertThat(keys.getFirst().getKeyRevocation()).isNull();

    final KeyRevocation revocation = keys.get(1).getKeyRevocation();
    assertThat(revocation).isNotNull();
    assertThat(revocation.getRevocationTime()).isEqualTo(new Date((NOW - 1800) * 1000));
    assertThat(revocation.getReason()).isEqualTo(KeyRevocation.Reason.COMPROMISED);
    assertThat(keys.get(1).getNotBeforeTime()).isEqualTo(new Date((NOW - 9000) * 1000));
    assertThat(keys.get(2).getKeyRevocation().getReason().getValue()).isEqualTo("lost");
  }

  @Test
  void build() throws Exception {
    final JWK key = new ECKeyGenerator(Curve.P_256).keyID("old-1")
        .expirationTime(new Date((NOW - 60) * 1000))
        .generate();
    final HistoricalKeysClaimsSet claimsSet =
        new HistoricalKeysClaimsSet(new EntityID(TA), new Date(NOW * 1000), new JWKSet(key));
    final HistoricalKeysClaimsSet parsed = new HistoricalKeysClaimsSet(claimsSet.toJWTClaimsSet());
    final JWK parsedKey = parsed.getKeys().getKeys().getFirst();
    assertThat(parsedKey.isPrivate()).isFalse();
    assertThat(parsedKey.getExpirationTime()).isEqualTo(new Date((NOW - 60) * 1000));

    final JWK withoutExp = new ECKeyGenerator(Curve.P_256).keyID("old-2").generate();
    assertThatThrownBy(() -> new HistoricalKeysClaimsSet(new EntityID(TA), new Date(NOW * 1000),
        new JWKSet(withoutExp))).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void invalid() throws Exception {
    final Map<String, Object> withoutExp = this.key("old-1");
    assertThatThrownBy(() -> new HistoricalKeysClaimsSet(JWTClaimsSet.parse(this.claims(List.of(withoutExp)))))
        .isInstanceOf(ParseException.class).hasMessageContaining("exp");

    final Map<String, Object> withoutKid = this.key("old-1");
    withoutKid.remove("kid");
    withoutKid.put("exp", NOW);
    assertThatThrownBy(() -> new HistoricalKeysClaimsSet(JWTClaimsSet.parse(this.claims(List.of(withoutKid)))))
        .isInstanceOf(ParseException.class).hasMessageContaining("kid");

    final Map<String, Object> revokedWithoutTime = this.key("old-1");
    revokedWithoutTime.put("exp", NOW);
    revokedWithoutTime.put("revoked", Map.of("reason", "compromised"));
    assertThatThrownBy(() -> new HistoricalKeysClaimsSet(
        JWTClaimsSet.parse(this.claims(List.of(revokedWithoutTime))))).isInstanceOf(ParseException.class);

    final Map<String, Object> noKeys = this.claims(List.of());
    noKeys.remove("keys");
    assertThatThrownBy(() -> new HistoricalKeysClaimsSet(JWTClaimsSet.parse(noKeys)))
        .isInstanceOf(ParseException.class).hasMessageContaining("keys");
    final Map<String, Object> keysNotArray = this.claims(List.of());
    keysNotArray.put("keys", "x");
    assertThatThrownBy(() -> new HistoricalKeysClaimsSet(JWTClaimsSet.parse(keysNotArray)))
        .isInstanceOf(ParseException.class);
    final Map<String, Object> noIat = this.claims(List.of());
    noIat.remove("iat");
    assertThatThrownBy(() -> new HistoricalKeysClaimsSet(JWTClaimsSet.parse(noIat)))
        .isInstanceOf(ParseException.class);
  }

  private Map<String, Object> claims(final List<Map<String, Object>> keys) {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", TA);
    claims.put("iat", NOW);
    claims.put("keys", new ArrayList<>(keys));
    return claims;
  }

  private Map<String, Object> key(final String kid) throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID(kid).generate();
    return new LinkedHashMap<>(key.toPublicJWK().toJSONObject());
  }

}
