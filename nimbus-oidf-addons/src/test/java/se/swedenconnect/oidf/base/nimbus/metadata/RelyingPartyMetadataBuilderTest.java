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

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.langtag.LangTag;
import com.nimbusds.oauth2.sdk.GrantType;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.federation.registration.ClientRegistrationType;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link RelyingPartyMetadataBuilder}.
 *
 * @author Martin Lindström
 */
class RelyingPartyMetadataBuilderTest {

  @Test
  void allParameters() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("rp-1").generate();
    final RelyingPartyMetadataBuilder builder = new RelyingPartyMetadataBuilder()
        .organizationName("Example AB")
        .organizationName("Exempel AB", "sv")
        .organizationIdentifier("urn:glue:iso6523:0007:5560000000")
        .organizationUri(URI.create("https://example.com"))
        .displayName("Example service")
        .displayName("Exempeltjänst", "sv")
        .description("A service")
        .keywords(List.of("example"))
        .contacts(List.of("support@example.com"))
        .logoUri(URI.create("https://example.com/logo.svg"))
        .policyUri(URI.create("https://example.com/policy"))
        .informationUri(URI.create("https://example.com/info"))
        .jwks(new JWKSet(key))
        .redirectUris(List.of(URI.create("https://rp.example.com/cb")))
        .responseTypes(List.of(ResponseType.CODE))
        .grantTypes(List.of(GrantType.AUTHORIZATION_CODE))
        .clientRegistrationTypes(List.of(ClientRegistrationType.AUTOMATIC))
        .clientName("Example RP")
        .clientName("Exempel-RP", "sv")
        .clientUri(URI.create("https://rp.example.com"))
        .clientUri(URI.create("https://rp.example.com/sv"), "sv")
        .tosUri(URI.create("https://rp.example.com/tos"))
        .subjectType(SubjectType.PAIRWISE)
        .sectorIdentifierUri(URI.create("https://rp.example.com/sector.json"))
        .tokenEndpointAuthMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
        .tokenEndpointAuthSigningAlg(JWSAlgorithm.ES256)
        .scope(new Scope("openid", "https://id.oidc.se/scope/naturalPersonNumber"))
        .defaultAcrValues(List.of(new ACR("http://id.elegnamnden.se/loa/1.0/loa3")))
        .defaultMaxAge(3600)
        .requireAuthTime(true)
        .requestUris(List.of(URI.create("https://rp.example.com/req")))
        .initiateLoginUri(URI.create("https://rp.example.com/login"))
        .postLogoutRedirectUris(List.of(URI.create("https://rp.example.com/logout")))
        .idTokenSignedResponseAlg(JWSAlgorithm.RS256)
        .idTokenEncryptedResponseAlg(JWEAlgorithm.RSA_OAEP_256)
        .idTokenEncryptedResponseEnc(EncryptionMethod.A256GCM)
        .userinfoSignedResponseAlg(JWSAlgorithm.RS256)
        .userinfoEncryptedResponseAlg(JWEAlgorithm.ECDH_ES)
        .userinfoEncryptedResponseEnc(EncryptionMethod.A128GCM)
        .requestObjectSigningAlg(JWSAlgorithm.ES256)
        .requestObjectEncryptionAlg(JWEAlgorithm.RSA_OAEP_256)
        .requestObjectEncryptionEnc(EncryptionMethod.A256GCM)
        .idTokenSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256))
        .userinfoSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256));

    final Map<String, Object> map = builder.toMap();
    assertThat(map)
        .containsEntry("organization_name#sv", "Exempel AB")
        .containsEntry("display_name#sv", "Exempeltjänst")
        .containsEntry("client_name#sv", "Exempel-RP")
        .containsEntry("client_uri#sv", "https://rp.example.com/sv")
        .containsEntry("redirect_uris", List.of("https://rp.example.com/cb"))
        .containsEntry("response_types", List.of("code"))
        .containsEntry("grant_types", List.of("authorization_code"))
        .containsEntry("client_registration_types", List.of("automatic"))
        .containsEntry("subject_type", "pairwise")
        .containsEntry("token_endpoint_auth_method", "private_key_jwt")
        .containsEntry("scope", "openid https://id.oidc.se/scope/naturalPersonNumber")
        .containsEntry("default_max_age", 3600)
        .containsEntry("require_auth_time", true)
        .containsEntry("id_token_encrypted_response_alg", "RSA-OAEP-256")
        .containsEntry("id_token_signing_alg_values_supported", List.of("RS256", "ES256"));
    assertThat(map.get("jwks").toString()).doesNotContain("\"d\"");
    assertThat(map).hasSize(44);

    final OIDCClientMetadata metadata = builder.build();
    assertThat(metadata.getRedirectionURIs()).containsExactly(URI.create("https://rp.example.com/cb"));
    assertThat(metadata.getName()).isEqualTo("Example RP");
    assertThat(metadata.getName(LangTag.parse("sv"))).isEqualTo("Exempel-RP");
    assertThat(metadata.getSubjectType()).isEqualTo(SubjectType.PAIRWISE);
    assertThat(metadata.getTokenEndpointAuthMethod()).isEqualTo(ClientAuthenticationMethod.PRIVATE_KEY_JWT);
    assertThat(metadata.getIDTokenJWEAlg()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
    assertThat(metadata.getJWKSet().getKeyByKeyId("rp-1")).isNotNull();
    assertThat(metadata.getCustomField("organization_identifier")).isEqualTo("urn:glue:iso6523:0007:5560000000");
    assertThat(metadata.getCustomField("display_name#sv")).isEqualTo("Exempeltjänst");

    // Round trip through the Nimbus parse method
    final JSONObject json = OIDCClientMetadata.parse(new JSONObject(map)).toJSONObject();
    assertThat(json).containsAllEntriesOf(map);
  }

  @Test
  void nullRemovesParameter() {
    final RelyingPartyMetadataBuilder builder = new RelyingPartyMetadataBuilder()
        .clientName("Example")
        .clientName("Exempel", "sv")
        .parameter("custom", "value");
    builder.clientName(null).clientName(null, "sv").parameter("custom", null);
    assertThat(builder.toMap()).isEmpty();
  }

  @Test
  void toMapGivesCopy() {
    final RelyingPartyMetadataBuilder builder = new RelyingPartyMetadataBuilder()
        .contacts(List.of("a@example.com"));
    @SuppressWarnings("unchecked") final List<Object> contacts = (List<Object>) builder.toMap().get("contacts");
    contacts.add("b@example.com");
    assertThat(builder.toMap().get("contacts")).isEqualTo(List.of("a@example.com"));
  }

  @Test
  void invalidMetadataFails() {
    assertThatThrownBy(() -> new RelyingPartyMetadataBuilder().parameter("redirect_uris", "not a list").build())
        .isInstanceOf(IllegalStateException.class);
  }

}
