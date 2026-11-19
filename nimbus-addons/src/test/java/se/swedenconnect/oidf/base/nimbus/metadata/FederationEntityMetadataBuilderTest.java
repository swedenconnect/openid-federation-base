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
package se.swedenconnect.oidf.base.nimbus.metadata;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.entities.FederationEntityMetadata;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link FederationEntityMetadataBuilder} and {@link ExtendedFederationEntityMetadata}.
 *
 * @author Martin Lindström
 */
class FederationEntityMetadataBuilderTest {

  private static final String TA = "https://ta.example.com";

  @Test
  void allParameters() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("fe-1").generate();
    final FederationEntityMetadataBuilder builder = new FederationEntityMetadataBuilder()
        .federationFetchEndpoint(URI.create(TA + "/fetch"))
        .federationListEndpoint(URI.create(TA + "/list"))
        .federationResolveEndpoint(URI.create(TA + "/resolve"))
        .federationTrustMarkStatusEndpoint(URI.create(TA + "/tm-status"))
        .federationTrustMarkListEndpoint(URI.create(TA + "/tm-list"))
        .federationTrustMarkEndpoint(URI.create(TA + "/tm"))
        .federationHistoricalKeysEndpoint(URI.create(TA + "/historical-keys"))
        .endpointAuthSigningAlgValuesSupported(List.of(JWSAlgorithm.ES256))
        .organizationName("Example AB")
        .organizationName("Exempel AB", "sv")
        .organizationIdentifier("urn:glue:iso6523:0007:5560000000")
        .organizationUri(URI.create("https://example.com"))
        .displayName("Example Trust Anchor")
        .displayName("Exempel tillitsankare", "sv")
        .description("The trust anchor")
        .description("Tillitsankaret", "sv")
        .keywords(List.of("federation"))
        .contacts(List.of("ops@example.com"))
        .logoUri(URI.create(TA + "/logo.svg"))
        .policyUri(URI.create(TA + "/policy"))
        .informationUri(URI.create(TA + "/info"))
        .jwks(new JWKSet(key))
        .jwksUri(URI.create(TA + "/jwks"))
        .signedJwksUri(URI.create(TA + "/signed-jwks"))
        .parameter("custom", 17);

    final Map<String, Object> map = builder.toMap();
    assertThat(map).hasSize(25);

    final ExtendedFederationEntityMetadata metadata = builder.build();
    assertThat(metadata.getFederationFetchEndpointURI()).isEqualTo(URI.create(TA + "/fetch"));
    assertThat(metadata.getFederationListEndpointURI()).isEqualTo(URI.create(TA + "/list"));
    assertThat(metadata.getFederationResolveEndpointURI()).isEqualTo(URI.create(TA + "/resolve"));
    assertThat(metadata.getFederationTrustMarkStatusEndpointURI()).isEqualTo(URI.create(TA + "/tm-status"));
    assertThat(metadata.getFederationTrustMarkListEndpointURI()).isEqualTo(URI.create(TA + "/tm-list"));
    assertThat(metadata.getFederationTrustMarkEndpointURI()).isEqualTo(URI.create(TA + "/tm"));
    assertThat(metadata.getFederationHistoricalKeysEndpointURI()).isEqualTo(URI.create(TA + "/historical-keys"));
    assertThat(metadata.getEndpointAuthSigningAlgs()).containsExactly(JWSAlgorithm.ES256);
    assertThat(metadata.getOrganizationName()).isEqualTo("Example AB");
    assertThat(metadata.getOrganizationIdentifier()).isEqualTo("urn:glue:iso6523:0007:5560000000");
    assertThat(metadata.getOrganizationURI()).isEqualTo(URI.create("https://example.com"));
    assertThat(metadata.getDisplayName()).isEqualTo("Example Trust Anchor");
    assertThat(metadata.getDescription()).isEqualTo("The trust anchor");
    assertThat(metadata.getKeywords()).containsExactly("federation");
    assertThat(metadata.getContacts()).containsExactly("ops@example.com");
    assertThat(metadata.getLogoURI()).isEqualTo(URI.create(TA + "/logo.svg"));
    assertThat(metadata.getPolicyURI()).isEqualTo(URI.create(TA + "/policy"));
    assertThat(metadata.getInformationURI()).isEqualTo(URI.create(TA + "/info"));
    assertThat(metadata.getJWKSet().getKeyByKeyId("fe-1")).isNotNull();
    assertThat(metadata.getJWKSet().getKeyByKeyId("fe-1").isPrivate()).isFalse();
    assertThat(metadata.getJWKSetURI()).isEqualTo(URI.create(TA + "/jwks"));
    assertThat(metadata.getSignedJWKSetURI()).isEqualTo(URI.create(TA + "/signed-jwks"));
    assertThat(metadata.getCustomParameters()).containsOnlyKeys(
        "organization_name#sv", "display_name#sv", "description#sv", "custom");
    assertThat(metadata.getCustomParameter("display_name#sv")).isEqualTo("Exempel tillitsankare");

    // Round trip
    assertThat(metadata.toMap()).isEqualTo(map);
    assertThat(ExtendedFederationEntityMetadata.parse(metadata.toMap()).toMap()).isEqualTo(map);
  }

  @Test
  void parseHidesNimbusMethods() throws Exception {
    final String json = """
        { "federation_trust_mark_endpoint": "https://ta.example.com/tm", "display_name#en": "TA" }""";
    final ExtendedFederationEntityMetadata fromString = ExtendedFederationEntityMetadata.parse(json);
    assertThat(fromString.getFederationTrustMarkEndpointURI()).isEqualTo(URI.create(TA + "/tm"));
    final ExtendedFederationEntityMetadata fromJson =
        ExtendedFederationEntityMetadata.parse(new JSONObject(Map.of("display_name#en", "TA")));
    assertThat(fromJson.getCustomParameter("display_name#en")).isEqualTo("TA");
  }

  @Test
  void isNimbusFederationEntityMetadata() {
    final FederationEntityMetadata metadata = new FederationEntityMetadataBuilder()
        .federationFetchEndpoint(URI.create(TA + "/fetch"))
        .federationTrustMarkEndpoint(URI.create(TA + "/tm"))
        .build();
    assertThat(metadata.getFederationFetchEndpointURI()).isEqualTo(URI.create(TA + "/fetch"));
    assertThat(metadata.toJSONObject()).containsEntry("federation_trust_mark_endpoint", TA + "/tm");
  }

  @Test
  void customParameterWithTypedFieldFails() {
    final ExtendedFederationEntityMetadata metadata = new ExtendedFederationEntityMetadata();
    assertThatThrownBy(() -> metadata.setCustomParameter("display_name", "x"))
        .isInstanceOf(IllegalArgumentException.class);
    metadata.setCustomParameter("x", "y");
    metadata.setCustomParameter("x", null);
    assertThat(metadata.getCustomParameters()).isEmpty();
  }

  @Test
  void invalidMetadataFails() {
    assertThatThrownBy(() -> ExtendedFederationEntityMetadata.parse(Map.of("keywords", "not a list")))
        .isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> ExtendedFederationEntityMetadata.parse(Map.of("jwks", Map.of("keys", "x"))))
        .isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> new FederationEntityMetadataBuilder().parameter("contacts", 1).build())
        .isInstanceOf(IllegalStateException.class);
  }

}
