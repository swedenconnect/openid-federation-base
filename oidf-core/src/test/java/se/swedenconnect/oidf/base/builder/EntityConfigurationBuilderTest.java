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

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.EntityConfigurationClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;
import se.swedenconnect.oidf.base.publish.EntityConfigurationTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.keys.TestCredentials.keys;

/**
 * Test cases for {@link EntityConfigurationBuilder} and {@link EntityConfigurationTemplate}.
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

  private final FederationStatementSigner signer = new FederationStatementSigner(this.keys);

  @Test
  void leaf() throws Exception {
    final Map<String, Object> rp = Map.of("client_registration_types", List.of("automatic"), "require_auth_time",
        false);
    final Map<String, Object> federationEntity = Map.of("organization_name", "Example");

    final EntityConfigurationJwt ec = this.signer.sign(new EntityConfigurationBuilder(LEAF)
        .clockSettings(CLOCK)
        .jwks(this.keys.getJwkSet())
        .authorityHints(List.of(IM))
        .metadata(EntityType.OPENID_RELYING_PARTY, rp)
        .metadata(EntityType.FEDERATION_ENTITY, federationEntity)
        .build());

    new FederationJwtVerifier(CLOCK).verifyEntityConfiguration(ec);
    assertThat(ec.getIssuer()).isEqualTo(LEAF);
    assertThat(ec.getSubject()).isEqualTo(LEAF);
    assertThat(ec.getKeyId()).isEqualTo("key-1");
    assertThat(ec.getSignedJWT().getHeader().getType()).isEqualTo(EntityConfigurationJwt.TYPE);
    assertThat(ec.getIssueTime()).isEqualTo(NOW);
    assertThat(ec.getExpirationTime()).isEqualTo(NOW.plus(Duration.ofDays(7)));
    assertThat(ec.getJwks().toJSONObject()).isEqualTo(this.keys.getJwkSet().toJSONObject());
    assertThat(ec.getClaimsSet().getMetadata()).containsOnlyKeys("openid_relying_party", "federation_entity");
    assertThat(ec.getClaimsSet().getMetadata("openid_relying_party")).isEqualTo(rp);
    assertThat(ec.getClaimsSet().getMetadata("federation_entity")).isEqualTo(federationEntity);
    assertThat(ec.getClaimsSet().getAuthorityHints()).containsExactly(IM);

    final JWTClaimsSet claims = ec.getSignedJWT().getJWTClaimsSet();
    assertThat(claims.getClaims()).doesNotContainKeys("crit", "trust_anchor_hints", "trust_marks",
        "trust_mark_issuers", "trust_mark_owners");
  }

  @Test
  void jwksRequired() {
    assertThatThrownBy(() -> new EntityConfigurationBuilder(LEAF).build())
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("jwks");
  }

  @Test
  void onlyPublicKeysAreIncluded() throws Exception {
    final JWKSet privateKeys = new JWKSet(new ECKeyGenerator(Curve.P_256).keyID("private").generate());
    final EntityConfigurationClaimsSet claimsSet = new EntityConfigurationBuilder(LEAF).jwks(privateKeys).build();
    assertThat(claimsSet.getJWKSet().getKeys()).singleElement().matches(k -> !k.isPrivate());
  }

  @Test
  void noRoleIsRequired() {
    final EntityConfigurationClaimsSet claimsSet =
        new EntityConfigurationBuilder(LEAF).clockSettings(CLOCK).jwks(this.keys.getJwkSet()).build();
    assertThat(claimsSet.getAuthorityHints()).isNull();
  }

  @Test
  void authorityHintsNotEmpty() {
    assertThatThrownBy(() -> new EntityConfigurationBuilder(LEAF).authorityHints(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationBuilder(LEAF).trustAnchorHints(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationBuilder(LEAF)
        .authorityHints(List.of(new EntityID("http://im.example.com"))))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void intermediate() throws Exception {
    final EntityConfigurationJwt ec = this.signer.sign(new EntityConfigurationBuilder(IM)
        .clockSettings(CLOCK)
        .jwks(this.keys.getJwkSet())
        .authorityHints(List.of(TA))
        .trustAnchorHints(List.of(TA))
        .lifetime(Duration.ofHours(1))
        .build());
    assertThat(ec.getExpirationTime()).isEqualTo(NOW.plus(Duration.ofHours(1)));
    assertThat(ec.getClaimsSet().getTrustAnchorHints()).containsExactly(TA);
    assertThat(ec.getClaimsSet().getMetadata()).isNull();
  }

  @Test
  void trustAnchor() throws Exception {
    final JWKSet ownerKeys = keys(NOW, ec("owner-1")).getJwkSet();
    final EntityConfigurationJwt ec = this.signer.sign(new EntityConfigurationBuilder(TA)
        .clockSettings(CLOCK)
        .jwks(this.keys.getJwkSet())
        .trustMarkIssuers("https://ta.example.com/tm/a", List.of(IM))
        .trustMarkIssuers("https://ta.example.com/tm/open", List.of())
        .trustMarkIssuers("https://ta.example.com/tm/removed", List.of())
        .trustMarkIssuers("https://ta.example.com/tm/removed", null)
        .trustMarkOwner("https://ta.example.com/tm/a", new TrustMarkOwner(IM, ownerKeys))
        .build());

    new FederationJwtVerifier(CLOCK).verifyEntityConfiguration(ec);
    assertThat(ec.getClaimsSet().getTrustMarkIssuers())
        .containsOnlyKeys("https://ta.example.com/tm/a", "https://ta.example.com/tm/open")
        .containsEntry("https://ta.example.com/tm/a", List.of(IM))
        .containsEntry("https://ta.example.com/tm/open", List.of());
    assertThat(ec.getClaimsSet().getTrustMarkOwners()).containsOnlyKeys("https://ta.example.com/tm/a");
    assertThat(ec.getSignedJWT().getJWTClaimsSet().getClaims())
        .doesNotContainKeys("authority_hints", "trust_anchor_hints", "crit");
  }

  @Test
  void trustAnchorHintsRequireAuthorityHints() {
    assertThatThrownBy(() -> new EntityConfigurationBuilder(TA).jwks(this.keys.getJwkSet())
        .trustAnchorHints(List.of(IM)).build())
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("trust_anchor_hints");

    final EntityConfigurationClaimsSet claimsSet = new EntityConfigurationBuilder(TA)
        .jwks(this.keys.getJwkSet())
        .authorityHints(List.of(IM))
        .trustAnchorHints(List.of(IM))
        .build();
    assertThat(claimsSet.getAuthorityHints()).containsExactly(IM);
    assertThat(claimsSet.getTrustMarkIssuers()).isNull();
  }

  @Test
  void criticalClaims() throws Exception {
    final EntityConfigurationJwt ec = this.signer.sign(new EntityConfigurationBuilder(LEAF)
        .clockSettings(CLOCK)
        .jwks(this.keys.getJwkSet())
        .authorityHints(List.of(IM))
        .claim("https://example.com/info", "x")
        .criticalClaim("https://example.com/must", Map.of("a", 1))
        .criticalClaim("https://example.com/must-too", true)
        .criticalClaim("https://example.com/removed", true)
        .claim("https://example.com/removed", null)
        .criticalClaim("https://example.com/not-critical", true)
        .claim("https://example.com/not-critical", false)
        .build());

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
    final EntityConfigurationBuilder builder = new EntityConfigurationBuilder(LEAF);
    for (final String name : List.of("iss", "metadata", "authority_hints", "trust_marks", "crit", "jwks",
        "metadata_policy")) {
      assertThatThrownBy(() -> builder.claim(name, "x")).isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(() -> builder.criticalClaim(name, "x")).isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Test
  void registrationPolicyIsRejected() {
    final EntityConfigurationBuilder builder = new EntityConfigurationBuilder(LEAF);
    assertThatThrownBy(() -> builder.claim("registration_policy", List.of("https://example.com/policy/1")))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("must not be included");
    assertThatThrownBy(() -> builder.criticalClaim("registration_policy", List.of("https://example.com/policy/1")))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void trustMarks() throws Exception {
    final FederationStatementSigner tmiSigner = new FederationStatementSigner(keys(NOW, ec("tmi-1")));
    final TrustMarkJwt trustMark = tmiSigner.sign(new TrustMarkBuilder(IM, LEAF, "https://ta.example.com/tm/a")
        .clockSettings(CLOCK).lifetime(Duration.ofDays(30)).build());
    final TrustMarkJwt otherSubject = tmiSigner.sign(new TrustMarkBuilder(IM, TA, "https://ta.example.com/tm/a")
        .clockSettings(CLOCK).lifetime(Duration.ofDays(30)).build());

    final EntityConfigurationJwt ec = this.signer.sign(new EntityConfigurationBuilder(LEAF)
        .clockSettings(CLOCK)
        .jwks(this.keys.getJwkSet())
        .authorityHints(List.of(IM))
        .trustMark(trustMark)
        .build());
    assertThat(ec.getTrustMarks()).extracting(TrustMarkJwt::serialize).containsExactly(trustMark.serialize());
    assertThat(Objects.requireNonNull(ec.getClaimsSet().getTrustMarkEntries()).getFirst().trustMarkType())
        .isEqualTo("https://ta.example.com/tm/a");

    assertThatThrownBy(() -> new EntityConfigurationBuilder(LEAF).trustMark(otherSubject))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void invalidSettings() {
    assertThatThrownBy(() -> new EntityConfigurationBuilder(new EntityID("http://rp.example.com")))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationBuilder(LEAF).lifetime(Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void fromTemplate() throws Exception {
    final JWKSet ownerKeys = keys(NOW, ec("owner-1")).getJwkSet();
    final EntityConfigurationTemplate template = new EntityConfigurationTemplate(TA, List.of(IM), List.of(IM),
        Map.of(EntityType.FEDERATION_ENTITY, Map.of("organization_name", "TA"),
            EntityType.OPENID_PROVIDER, Map.of("issuer", "https://ta.example.com")),
        Map.of("https://ta.example.com/tm/a", List.of(IM)),
        Map.of("https://ta.example.com/tm/a", new TrustMarkOwner(IM, ownerKeys)),
        Map.of("https://example.com/info", "x", "https://example.com/must", true),
        Set.of("https://example.com/must"));

    final EntityConfigurationJwt ec = this.signer.sign(new EntityConfigurationBuilder(template)
        .clockSettings(CLOCK)
        .jwks(this.keys.getJwkSet())
        .build());
    final EntityConfigurationClaimsSet claimsSet = ec.getClaimsSet();
    assertThat(claimsSet.getAuthorityHints()).containsExactly(IM);
    assertThat(claimsSet.getTrustAnchorHints()).containsExactly(IM);
    assertThat(claimsSet.getMetadata()).containsOnlyKeys("federation_entity", "openid_provider");
    assertThat(claimsSet.getTrustMarkIssuers()).containsOnlyKeys("https://ta.example.com/tm/a");
    assertThat(claimsSet.getTrustMarkOwners()).containsOnlyKeys("https://ta.example.com/tm/a");
    assertThat(claimsSet.getCriticalExtensionClaims()).containsExactly("https://example.com/must");
    assertThat(claimsSet.getClaim("https://example.com/info")).isEqualTo("x");
  }

  @Test
  void templateChecks() {
    assertThatThrownBy(() -> new EntityConfigurationTemplate(LEAF, null, List.of(TA), null, null, null, null, null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("trust_anchor_hints");
    assertThatThrownBy(() -> new EntityConfigurationTemplate(LEAF, List.of(), null, null, null, null, null, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationTemplate(new EntityID("http://rp.example.com"), null, null, null,
        null, null, null, null)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationTemplate(LEAF, null, null, null, null, null,
        Map.of("authority_hints", List.of()), null)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationTemplate(LEAF, null, null, null, null, null,
        Map.of("registration_policy", List.of()), null)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationTemplate(LEAF, null, null, null, null, null,
        Map.of("https://example.com/info", "x"), Set.of("https://example.com/other")))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("https://example.com/other");
  }

  @Test
  void templateIsImmutable() {
    final EntityConfigurationTemplate template = new EntityConfigurationTemplate(LEAF, List.of(IM), null,
        Map.of(EntityType.FEDERATION_ENTITY, Map.of("organization_name", "RP")), null, null, null, null);
    assertThat(template.getEntityId()).isEqualTo(LEAF);
    assertThat(template.getTrustAnchorHints()).isNull();
    assertThat(template.getTrustMarkIssuers()).isEmpty();
    assertThat(template.getClaims()).isEmpty();
    assertThat(template.getCriticalClaims()).isEmpty();
    assertThat(template.getMetadata()).isUnmodifiable();
    assertThat(template.getMetadata().get(EntityType.FEDERATION_ENTITY)).isUnmodifiable();
  }

}
