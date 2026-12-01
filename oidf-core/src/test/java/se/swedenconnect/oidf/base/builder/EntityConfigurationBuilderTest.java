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

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.keys.TestCredentials.keys;

/**
 * Test cases for the Entity Configuration builders.
 *
 * @author Martin Lindström
 */
class EntityConfigurationBuilderTest {

  static final Instant NOW = Instant.parse("2026-11-25T12:00:00Z");

  static final ClockSettings CLOCK = ClockSettings.defaults().withClock(Clock.fixed(NOW, ZoneOffset.UTC));

  static final EntityID LEAF = new EntityID("https://rp.example.com");

  static final EntityID IM = new EntityID("https://im.example.com");

  static final EntityID TA = new EntityID("https://ta.example.com");

  private final CredentialFederationEntityKeys keys = keys(NOW, ec("key-1"));

  @Test
  void leaf() throws Exception {
    final Map<String, Object> rp = Map.of("client_registration_types", List.of("automatic"), "require_auth_time",
        false);
    final Map<String, Object> federationEntity = Map.of("organization_name", "Example");

    final EntityConfigurationJwt ec = new LeafEntityConfigurationBuilder(LEAF, this.keys)
        .clockSettings(CLOCK)
        .authorityHints(List.of(IM))
        .metadata(EntityType.OPENID_RELYING_PARTY, rp)
        .metadata(EntityType.FEDERATION_ENTITY, federationEntity)
        .build();

    new FederationJwtVerifier(CLOCK).verifyEntityConfiguration(ec);
    assertThat(ec.getIssuer()).isEqualTo(LEAF);
    assertThat(ec.getSubject()).isEqualTo(LEAF);
    assertThat(ec.getKeyId()).isEqualTo("key-1");
    assertThat(ec.getIssueTime()).isEqualTo(NOW);
    assertThat(ec.getExpirationTime()).isEqualTo(NOW.plus(Duration.ofDays(7)));
    assertThat(ec.getJwks().toJSONObject()).isEqualTo(this.keys.getJwkSet().toJSONObject());
    assertThat(ec.getClaimsSet().getMetadata()).containsOnlyKeys("openid_relying_party", "federation_entity");
    assertThat(ec.getClaimsSet().getMetadata("openid_relying_party")).isEqualTo(rp);
    assertThat(ec.getClaimsSet().getMetadata("federation_entity")).isEqualTo(federationEntity);
    assertThat(ec.getClaimsSet().getAuthorityHints()).containsExactly(IM);

    final JWTClaimsSet claims = ec.getSignedJWT().getJWTClaimsSet();
    assertThat(claims.getClaims()).doesNotContainKeys("crit", "trust_anchor_hints", "trust_marks");
  }

  @Test
  void authorityHintsRequiredAndNotEmpty() {
    assertThatThrownBy(() -> new LeafEntityConfigurationBuilder(LEAF, this.keys).build())
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("authority_hints");
    assertThatThrownBy(() -> new IntermediateEntityConfigurationBuilder(IM, this.keys).build())
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("authority_hints");
    assertThatThrownBy(() -> new LeafEntityConfigurationBuilder(LEAF, this.keys).authorityHints(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new LeafEntityConfigurationBuilder(LEAF, this.keys).trustAnchorHints(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new LeafEntityConfigurationBuilder(LEAF, this.keys)
        .authorityHints(List.of(new EntityID("http://im.example.com"))))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void intermediate() throws Exception {
    final EntityConfigurationJwt ec = new IntermediateEntityConfigurationBuilder(IM, this.keys)
        .clockSettings(CLOCK)
        .authorityHints(List.of(TA))
        .trustAnchorHints(List.of(TA))
        .lifetime(Duration.ofHours(1))
        .build();
    assertThat(ec.getExpirationTime()).isEqualTo(NOW.plus(Duration.ofHours(1)));
    assertThat(ec.getClaimsSet().getTrustAnchorHints()).containsExactly(TA);
    assertThat(ec.getClaimsSet().getMetadata()).isNull();
  }

  @Test
  void trustAnchor() throws Exception {
    final JWKSet ownerKeys = keys(NOW, ec("owner-1")).getJwkSet();
    final EntityConfigurationJwt ec = new TrustAnchorEntityConfigurationBuilder(TA, this.keys)
        .clockSettings(CLOCK)
        .trustMarkIssuers("https://ta.example.com/tm/a", List.of(IM))
        .trustMarkIssuers("https://ta.example.com/tm/open", List.of())
        .trustMarkOwner("https://ta.example.com/tm/a", new TrustMarkOwner(IM, ownerKeys))
        .build();

    new FederationJwtVerifier(CLOCK).verifyEntityConfiguration(ec);
    assertThat(ec.getClaimsSet().getTrustMarkIssuers())
        .containsEntry("https://ta.example.com/tm/a", List.of(IM))
        .containsEntry("https://ta.example.com/tm/open", List.of());
    assertThat(ec.getClaimsSet().getTrustMarkOwners()).containsOnlyKeys("https://ta.example.com/tm/a");
    assertThat(ec.getSignedJWT().getJWTClaimsSet().getClaims())
        .doesNotContainKeys("authority_hints", "trust_anchor_hints", "crit");
  }

  @Test
  void trustAnchorWithSuperiors() throws Exception {
    assertThatThrownBy(() -> new TrustAnchorEntityConfigurationBuilder(TA, this.keys)
        .trustAnchorHints(List.of(IM)).build())
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("trust_anchor_hints");

    final EntityConfigurationJwt ec = new TrustAnchorEntityConfigurationBuilder(TA, this.keys)
        .clockSettings(CLOCK)
        .authorityHints(List.of(IM))
        .trustAnchorHints(List.of(IM))
        .build();
    assertThat(ec.getClaimsSet().getAuthorityHints()).containsExactly(IM);
    assertThat(ec.getClaimsSet().getTrustMarkIssuers()).isNull();
  }

  @Test
  void criticalClaims() throws Exception {
    final EntityConfigurationJwt ec = new LeafEntityConfigurationBuilder(LEAF, this.keys)
        .clockSettings(CLOCK)
        .authorityHints(List.of(IM))
        .claim("https://example.com/info", "x")
        .criticalClaim("https://example.com/must", Map.of("a", 1))
        .criticalClaim("https://example.com/must-too", true)
        .criticalClaim("https://example.com/removed", true)
        .claim("https://example.com/removed", null)
        .criticalClaim("https://example.com/not-critical", true)
        .claim("https://example.com/not-critical", false)
        .build();

    final Map<String, Object> claims = ec.getSignedJWT().getJWTClaimsSet().getClaims();
    assertThat(claims.get("crit")).isEqualTo(List.of("https://example.com/must", "https://example.com/must-too"));
    assertThat(claims).containsEntry("https://example.com/info", "x")
        .containsEntry("https://example.com/not-critical", false)
        .doesNotContainKey("https://example.com/removed");
    assertThat(ec.getClaimsSet().getCriticalExtensionClaims())
        .containsExactly("https://example.com/must", "https://example.com/must-too");
  }

  @Test
  void definedClaimsAreRejected() {
    final LeafEntityConfigurationBuilder builder = new LeafEntityConfigurationBuilder(LEAF, this.keys);
    for (final String name : List.of("iss", "metadata", "authority_hints", "trust_marks", "crit", "jwks",
        "metadata_policy")) {
      assertThatThrownBy(() -> builder.claim(name, "x")).isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(() -> builder.criticalClaim(name, "x")).isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Test
  void registrationPolicyIsRejected() {
    final LeafEntityConfigurationBuilder builder = new LeafEntityConfigurationBuilder(LEAF, this.keys);
    assertThatThrownBy(() -> builder.claim("registration_policy", List.of("https://example.com/policy/1")))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("must not be included");
    assertThatThrownBy(() -> builder.criticalClaim("registration_policy", List.of("https://example.com/policy/1")))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void trustMarks() throws Exception {
    final CredentialFederationEntityKeys tmiKeys = keys(NOW, ec("tmi-1"));
    final TrustMarkJwt trustMark = new TrustMarkBuilder(IM, LEAF, "https://ta.example.com/tm/a", tmiKeys)
        .clockSettings(CLOCK).lifetime(Duration.ofDays(30)).build();
    final TrustMarkJwt otherSubject = new TrustMarkBuilder(IM, TA, "https://ta.example.com/tm/a", tmiKeys)
        .clockSettings(CLOCK).lifetime(Duration.ofDays(30)).build();

    final EntityConfigurationJwt ec = new LeafEntityConfigurationBuilder(LEAF, this.keys)
        .clockSettings(CLOCK)
        .authorityHints(List.of(IM))
        .trustMark(trustMark)
        .build();
    assertThat(ec.getTrustMarks()).extracting(TrustMarkJwt::serialize).containsExactly(trustMark.serialize());
    assertThat(Objects.requireNonNull(ec.getClaimsSet().getTrustMarkEntries()).getFirst().trustMarkType())
        .isEqualTo("https://ta.example.com/tm/a");

    assertThatThrownBy(() -> new LeafEntityConfigurationBuilder(LEAF, this.keys).trustMark(otherSubject))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void invalidSettings() {
    assertThatThrownBy(() -> new LeafEntityConfigurationBuilder(new EntityID("http://rp.example.com"), this.keys))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new LeafEntityConfigurationBuilder(LEAF, this.keys).lifetime(Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void claimsSetIsACopy() throws Exception {
    final EntityConfigurationJwt ec = new LeafEntityConfigurationBuilder(LEAF, this.keys)
        .clockSettings(CLOCK)
        .authorityHints(List.of(IM))
        .build();
    ec.getClaimsSet().setAuthorityHints(List.of(TA));
    assertThat(ec.getClaimsSet().getAuthorityHints()).containsExactly(IM);
    assertThat(ec.getClaimsSet()).isNotSameAs(ec.getClaimsSet());
  }

}
