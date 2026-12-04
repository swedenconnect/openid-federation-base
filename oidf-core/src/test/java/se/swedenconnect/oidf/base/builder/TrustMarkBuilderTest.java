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
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.TestJwts;
import se.swedenconnect.oidf.base.model.TrustMarkDelegationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.CLOCK;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.LEAF;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.NOW;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.keys.TestCredentials.keys;

/**
 * Test cases for {@link TrustMarkBuilder}.
 *
 * @author Martin Lindström
 */
class TrustMarkBuilderTest {

  private static final EntityID TMI = new EntityID("https://tmi.example.com");

  private static final EntityID OWNER = new EntityID("https://owner.example.com");

  private static final String TYPE = "https://ta.example.com/tm/certified";

  private static final Duration DAY = Duration.ofDays(1);

  private final CredentialFederationEntityKeys keys = keys(NOW, ec("tmi-1"));

  private final ECKey ownerKey = TestJwts.key("owner-1");

  @Test
  void trustMark() throws Exception {
    final TrustMarkJwt trustMark = this.signed(this.builder()
        .lifetime(Duration.ofDays(30))
        .logoUri(URI.create("https://tmi.example.com/logo.svg"))
        .ref(URI.create("https://tmi.example.com/about"))
        .criticalClaim("https://example.com/level", "high")
        );

    new FederationJwtVerifier(CLOCK).verifyTrustMark(trustMark, LEAF, TMI, this.keys.getJwkSet(), null);
    assertThat(trustMark.getTrustMarkType()).isEqualTo(TYPE);
    assertThat(trustMark.getKeyId()).isEqualTo("tmi-1");
    assertThat(trustMark.getSignedJWT().getHeader().getType()).isEqualTo(TrustMarkJwt.TYPE);
    assertThat(trustMark.getIssueTime()).isEqualTo(NOW);
    assertThat(trustMark.getExpirationTime()).isEqualTo(NOW.plus(Duration.ofDays(30)));
    assertThat(trustMark.getClaimsSet().getLogoURI()).isEqualTo(URI.create("https://tmi.example.com/logo.svg"));
    assertThat(trustMark.getClaimsSet().getReference()).isEqualTo(URI.create("https://tmi.example.com/about"));
    final Map<String, Object> claims = trustMark.getSignedJWT().getJWTClaimsSet().getClaims();
    assertThat(claims).containsEntry("https://example.com/level", "high").doesNotContainKeys("delegation", "id");
    assertThat(claims.get("crit")).isEqualTo(List.of("https://example.com/level"));
  }

  @Test
  void expiration() throws Exception {
    assertThatThrownBy(() -> this.signed(this.builder()))
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("noExpiration");

    assertThat(this.signed(this.builder().noExpiration()).getExpirationTime()).isNull();
    assertThat(this.signed(this.builder().expirationTime(NOW.plus(DAY))).getExpirationTime()).isEqualTo(NOW.plus(DAY));
    assertThat(this.signed(this.builder().noExpiration().lifetime(DAY)).getExpirationTime()).isEqualTo(NOW.plus(DAY));
    assertThat(this.signed(this.builder().lifetime(DAY).noExpiration()).getExpirationTime()).isNull();

    assertThatThrownBy(() -> this.signed(this.builder().expirationTime(NOW))).isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> this.builder().lifetime(Duration.ZERO)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void delegation() throws Exception {
    final TrustMarkDelegationJwt delegation = this.delegation(TMI, TYPE, NOW.plus(DAY.multipliedBy(30)));
    final TrustMarkJwt trustMark = this.signed(this.builder().lifetime(DAY.multipliedBy(30)).delegation(delegation));

    assertThat(Objects.requireNonNull(trustMark.getDelegation()).serialize()).isEqualTo(delegation.serialize());
    new FederationJwtVerifier(CLOCK).verifyTrustMark(trustMark, LEAF, TMI, this.keys.getJwkSet(),
        new TrustMarkOwner(OWNER, new JWKSet(this.ownerKey.toPublicJWK())));

    final TrustMarkDelegationJwt noExp = this.delegation(TMI, TYPE, null);
    assertThat(this.signed(this.builder().noExpiration().delegation(noExp)).getExpirationTime()).isNull();
  }

  @Test
  void delegationMustMatch() {
    assertThatThrownBy(() -> this.builder().delegation(this.delegation(OWNER, TYPE, null)))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("issued to");
    assertThatThrownBy(() -> this.builder().delegation(this.delegation(TMI, "https://other.example.com/tm", null)))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("type");
  }

  @Test
  void trustMarkMustNotOutliveDelegation() throws Exception {
    final TrustMarkDelegationJwt delegation = this.delegation(TMI, TYPE, NOW.plus(DAY));
    assertThatThrownBy(() -> this.signed(this.builder().lifetime(DAY.multipliedBy(2)).delegation(delegation)))
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("delegation");
    assertThatThrownBy(() -> this.signed(this.builder().noExpiration().delegation(delegation)))
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("delegation");
    assertThat(this.signed(this.builder().lifetime(DAY).delegation(delegation)).getExpirationTime())
        .isEqualTo(NOW.plus(DAY));
  }

  @Test
  void definedClaimsAreRejected() {
    for (final String name : List.of("iss", "sub", "trust_mark_type", "iat", "exp", "logo_uri", "ref", "delegation",
        "crit")) {
      assertThatThrownBy(() -> this.builder().claim(name, "x")).isInstanceOf(IllegalArgumentException.class);
    }
    assertThatThrownBy(() -> new TrustMarkBuilder(TMI, LEAF, " "))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private TrustMarkBuilder builder() {
    return new TrustMarkBuilder(TMI, LEAF, TYPE).clockSettings(CLOCK);
  }

  private TrustMarkJwt signed(final TrustMarkBuilder builder) throws Exception {
    return new FederationStatementSigner(this.keys).sign(builder.build());
  }

  private TrustMarkDelegationJwt delegation(final EntityID subject, final String type, final Instant exp)
      throws Exception {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", OWNER.getValue());
    claims.put("sub", subject.getValue());
    claims.put("trust_mark_type", type);
    claims.put("iat", NOW.minus(DAY).getEpochSecond());
    if (exp != null) {
      claims.put("exp", exp.getEpochSecond());
    }
    return TrustMarkDelegationJwt.parse(TestJwts.sign("trust-mark-delegation+jwt", this.ownerKey, claims));
  }

}
