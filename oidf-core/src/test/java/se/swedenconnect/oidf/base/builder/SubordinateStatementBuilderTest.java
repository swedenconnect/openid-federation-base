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
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.SubordinateStatementClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.CLOCK;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.IM;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.LEAF;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.NOW;
import static se.swedenconnect.oidf.base.builder.EntityConfigurationBuilderTest.TA;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.keys.TestCredentials.keys;

/**
 * Test cases for {@link SubordinateStatementBuilder}.
 *
 * @author Martin Lindström
 */
class SubordinateStatementBuilderTest {

  private final CredentialFederationEntityKeys issuerKeys = keys(NOW, ec("ta-1"));

  private final CredentialFederationEntityKeys leafKeys = keys(NOW, ec("leaf-1"));

  private final JWKSet leafJwks = this.leafKeys.getJwkSet();

  @Test
  void subordinateStatement() throws Exception {
    final Map<String, Object> policy = Map.of("scope", Map.of("subset_of", List.of("openid", "profile")));
    final Map<String, Object> metadata = Map.of("organization_name", "Example");
    final TrustChainConstraints constraints = new TrustChainConstraints(1, null, null, null);

    final SubordinateStatementJwt statement = this.sign(this.builder()
        .metadata(EntityType.FEDERATION_ENTITY, metadata)
        .metadataPolicy(EntityType.OPENID_RELYING_PARTY, policy)
        .constraints(constraints)
        .sourceEndpoint(URI.create("https://ta.example.com/fetch"))
        .build());

    new FederationJwtVerifier(CLOCK).verify(statement, this.issuerKeys.getJwkSet());
    assertThat(statement.getIssuer()).isEqualTo(TA);
    assertThat(statement.getSubject()).isEqualTo(LEAF);
    assertThat(statement.getKeyId()).isEqualTo("ta-1");
    assertThat(statement.getSignedJWT().getHeader().getType()).isEqualTo(SubordinateStatementJwt.TYPE);
    assertThat(statement.getExpirationTime()).isEqualTo(NOW.plus(Duration.ofDays(7)));
    assertThat(statement.getJwks().toJSONObject()).isEqualTo(this.leafJwks.toJSONObject());
    assertThat(statement.getClaimsSet().getMetadata("federation_entity")).isEqualTo(metadata);
    assertThat(statement.getClaimsSet().getMetadataPolicies()).containsEntry("openid_relying_party", policy);
    assertThat(statement.getClaimsSet().getTrustChainConstraints()).isEqualTo(constraints);
    assertThat(statement.getClaimsSet().getSourceEndpoint()).isEqualTo(URI.create("https://ta.example.com/fetch"));
    assertThat(statement.getSignedJWT().getJWTClaimsSet().getClaims())
        .doesNotContainKeys("metadata_policy_crit", "crit", "ec_location");
  }

  @Test
  void metadataPolicyCrit() throws Exception {
    final SubordinateStatementJwt statement = this.sign(this.builder()
        .metadataPolicyCrit(List.of("regexp"))
        .build());
    assertThat(statement.getClaimsSet().getMetadataPolicyCrit()).containsExactly("regexp");

    assertThatThrownBy(() -> this.builder().metadataPolicyCrit(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    for (final String standard : List.of("value", "add", "default", "one_of", "subset_of", "superset_of",
        "essential")) {
      assertThatThrownBy(() -> this.builder().metadataPolicyCrit(List.of("regexp", standard)))
          .isInstanceOf(IllegalArgumentException.class).hasMessageContaining(standard);
    }
    assertThat(this.builder().metadataPolicyCrit(List.of("regexp")).metadataPolicyCrit(null).build()
        .getMetadataPolicyCrit()).isNull();
  }

  @Test
  void registrationPolicy() throws Exception {
    final URI policy = URI.create("https://example.com/policy/verified");
    final SubordinateStatementJwt statement = this.sign(this.builder().registrationPolicy(List.of(policy)).build());
    assertThat(statement.getClaimsSet().getRegistrationPolicy()).containsExactly(policy);
    assertThat(statement.getClaimsSet().getCriticalExtensionClaims()).isNull();

    final SubordinateStatementJwt critical = this.sign(this.builder()
        .registrationPolicy(List.of(policy), true)
        .criticalClaim("https://example.com/must", true)
        .build());
    assertThat(critical.getClaimsSet().getRegistrationPolicy()).containsExactly(policy);
    assertThat(critical.getClaimsSet().getCriticalExtensionClaims())
        .containsExactly("registration_policy", "https://example.com/must");

    final SubordinateStatementJwt removed = this.sign(this.builder().registrationPolicy(List.of(policy), true)
        .registrationPolicy(null, true).build());
    assertThat(removed.getClaimsSet().getRegistrationPolicy()).isNull();
    assertThat(removed.getClaimsSet().getCriticalExtensionClaims()).isNull();

    assertThatThrownBy(() -> this.builder().registrationPolicy(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.builder().claim("registration_policy", List.of(policy.toString())))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.builder().criticalClaim("registration_policy", List.of(policy.toString())))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void ecLocation() throws Exception {
    final SubordinateStatementJwt https = this.sign(this.builder()
        .ecLocation(URI.create("https://ta.example.com/hosted/rp"))
        .build());
    assertThat(https.getSignedJWT().getJWTClaimsSet().getStringClaim("ec_location"))
        .isEqualTo("https://ta.example.com/hosted/rp");
    assertThat(https.getSignedJWT().getJWTClaimsSet().getClaims()).doesNotContainKey("crit");

    final EntityConfigurationJwt ec = new FederationStatementSigner(this.leafKeys).sign(new EntityConfigurationBuilder(LEAF)
        .clockSettings(CLOCK).jwks(this.leafJwks).authorityHints(List.of(TA)).build());
    final SubordinateStatementJwt data = this.sign(this.builder().ecLocation(ec).criticalClaim("https://example.com/x", 1)
        .build());
    assertThat(data.getSignedJWT().getJWTClaimsSet().getStringClaim("ec_location"))
        .isEqualTo("data:application/entity-statement+jwt," + ec.serialize());
    assertThat(data.getSignedJWT().getJWTClaimsSet().getStringListClaim("crit"))
        .containsExactly("https://example.com/x");

    final SubordinateStatementJwt dataUri = this.sign(this.builder()
        .ecLocation(URI.create("data:application/entity-statement+jwt," + ec.serialize()))
        .build());
    assertThat(dataUri.getSignedJWT().getJWTClaimsSet().getStringClaim("ec_location"))
        .isEqualTo("data:application/entity-statement+jwt," + ec.serialize());
  }

  @Test
  void invalidEcLocation() throws Exception {
    for (final String value : List.of("http://ta.example.com/rp", "data:application/entity-statement+jwt;base64,eyJ",
        "data:text/plain,abc", "data:application/entity-statement+jwt,")) {
      assertThatThrownBy(() -> this.builder().ecLocation(URI.create(value)))
          .isInstanceOf(IllegalArgumentException.class);
    }
    final EntityConfigurationJwt other = new FederationStatementSigner(this.leafKeys).sign(new EntityConfigurationBuilder(IM)
        .clockSettings(CLOCK).jwks(this.leafJwks).authorityHints(List.of(TA)).build());
    assertThatThrownBy(() -> this.builder().ecLocation(other)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.builder().claim("ec_location", "https://x.example.com"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.builder().criticalClaim("ec_location", "https://x.example.com"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void invalidSettings() {
    assertThatThrownBy(() -> new SubordinateStatementBuilder(TA, TA, this.leafJwks))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new SubordinateStatementBuilder(TA, new EntityID("http://rp.example.com"),
        this.leafJwks)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.builder().claim("constraints", Map.of()))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private SubordinateStatementBuilder builder() {
    return new SubordinateStatementBuilder(TA, LEAF, this.leafJwks).clockSettings(CLOCK);
  }

  private SubordinateStatementJwt sign(final SubordinateStatementClaimsSet claimsSet) throws Exception {
    return new FederationStatementSigner(this.issuerKeys).sign(claimsSet);
  }

}
