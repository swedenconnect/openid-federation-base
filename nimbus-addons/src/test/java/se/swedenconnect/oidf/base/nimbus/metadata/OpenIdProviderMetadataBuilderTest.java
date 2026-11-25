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
import com.nimbusds.oauth2.sdk.GrantType;
import com.nimbusds.oauth2.sdk.ResponseMode;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.federation.registration.ClientRegistrationType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link OpenIdProviderMetadataBuilder}.
 *
 * @author Martin Lindström
 */
class OpenIdProviderMetadataBuilderTest {

  private static final String OP = "https://op.example.com";

  @Test
  void allParameters() throws Exception {
    final OpenIdProviderMetadataBuilder builder = new OpenIdProviderMetadataBuilder(new Issuer(OP))
        .organizationName("Example AB")
        .organizationIdentifier("urn:glue:iso6523:0007:5560000000")
        .displayName("Example OP")
        .displayName("Exempel-OP", "sv")
        .logoUri(URI.create(OP + "/logo.svg"))
        .contacts(List.of("support@example.com"))
        .jwksUri(URI.create(OP + "/jwks"))
        .signedJwksUri(URI.create(OP + "/signed-jwks"))
        .authorizationEndpoint(URI.create(OP + "/authorize"))
        .tokenEndpoint(URI.create(OP + "/token"))
        .userinfoEndpoint(URI.create(OP + "/userinfo"))
        .endSessionEndpoint(URI.create(OP + "/logout"))
        .federationRegistrationEndpoint(URI.create(OP + "/register"))
        .clientRegistrationTypesSupported(List.of(ClientRegistrationType.AUTOMATIC, ClientRegistrationType.EXPLICIT))
        .scopesSupported(new Scope("openid", "https://id.oidc.se/scope/naturalPersonNumber"))
        .claimsSupported(List.of("sub", "https://id.oidc.se/claim/personalIdentityNumber"))
        .responseTypesSupported(List.of(ResponseType.CODE))
        .responseModesSupported(List.of(ResponseMode.QUERY, ResponseMode.FORM_POST))
        .grantTypesSupported(List.of(GrantType.AUTHORIZATION_CODE))
        .acrValuesSupported(List.of(new ACR("http://id.elegnamnden.se/loa/1.0/loa3")))
        .subjectTypesSupported(List.of(SubjectType.PUBLIC, SubjectType.PAIRWISE))
        .tokenEndpointAuthMethodsSupported(List.of(ClientAuthenticationMethod.PRIVATE_KEY_JWT))
        .tokenEndpointAuthSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256))
        .idTokenSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256))
        .idTokenEncryptionAlgValuesSupported(List.of(JWEAlgorithm.RSA_OAEP_256))
        .idTokenEncryptionEncValuesSupported(List.of(EncryptionMethod.A256GCM))
        .userinfoSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256))
        .userinfoEncryptionAlgValuesSupported(List.of(JWEAlgorithm.RSA_OAEP_256))
        .userinfoEncryptionEncValuesSupported(List.of(EncryptionMethod.A256GCM))
        .requestObjectSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256, new JWSAlgorithm("none")))
        .requestObjectEncryptionAlgValuesSupported(List.of(JWEAlgorithm.RSA_OAEP_256))
        .requestObjectEncryptionEncValuesSupported(List.of(EncryptionMethod.A256GCM))
        .codeChallengeMethodsSupported(List.of(CodeChallengeMethod.S256))
        .claimsParameterSupported(true)
        .requestParameterSupported(true)
        .requestUriParameterSupported(true)
        .requireRequestUriRegistration(true)
        .uiLocalesSupported(List.of("sv", "en"))
        .claimsLocalesSupported(List.of("sv"))
        .serviceDocumentation(URI.create(OP + "/docs"))
        .opPolicyUri(URI.create(OP + "/policy"))
        .opTosUri(URI.create(OP + "/tos"))
        .userMessageSupported(true)
        .userMessageSupportedMimeTypes(List.of("text/plain", "text/markdown"))
        .authnProviderSupported(true);

    final Map<String, Object> map = builder.toMap();
    assertThat(map)
        .containsEntry("issuer", OP)
        .containsEntry("display_name#sv", "Exempel-OP")
        .containsEntry("scopes_supported", List.of("openid", "https://id.oidc.se/scope/naturalPersonNumber"))
        .containsEntry("subject_types_supported", List.of("public", "pairwise"))
        .containsEntry("response_modes_supported", List.of("query", "form_post"))
        .containsEntry("code_challenge_methods_supported", List.of("S256"))
        .containsEntry("client_registration_types_supported", List.of("automatic", "explicit"))
        .containsEntry("request_object_signing_alg_values_supported", List.of("RS256", "none"))
        .containsEntry("https://id.oidc.se/disco/userMessageSupported", true)
        .containsEntry("https://id.oidc.se/disco/userMessageSupportedMimeTypes", List.of("text/plain", "text/markdown"))
        .containsEntry("https://id.oidc.se/disco/authnProviderSupported", true);
    assertThat(map).hasSize(46);

    final OIDCProviderMetadata metadata = builder.build();
    assertThat(metadata.getIssuer()).isEqualTo(new Issuer(OP));
    assertThat(metadata.getAuthorizationEndpointURI()).isEqualTo(URI.create(OP + "/authorize"));
    assertThat(metadata.getSubjectTypes()).containsExactly(SubjectType.PUBLIC, SubjectType.PAIRWISE);
    assertThat(metadata.getCodeChallengeMethods()).containsExactly(CodeChallengeMethod.S256);
    assertThat(metadata.supportsClaimsParam()).isTrue();
    assertThat(metadata.getUILocales()).hasSize(2);
    assertThat(metadata.getCustomParameter("https://id.oidc.se/disco/userMessageSupported")).isEqualTo(true);
    assertThat(metadata.getCustomParameter("organization_identifier")).isEqualTo("urn:glue:iso6523:0007:5560000000");

    // Round trip through the Nimbus parse method
    final JSONObject json = OIDCProviderMetadata.parse(new JSONObject(map)).toJSONObject();
    assertThat(json).containsAllEntriesOf(map);
  }

  @Test
  void minimalMetadata() {
    final OIDCProviderMetadata metadata = new OpenIdProviderMetadataBuilder(new Issuer(OP))
        .subjectTypesSupported(List.of(SubjectType.PUBLIC))
        .signedJwksUri(URI.create(OP + "/signed-jwks"))
        .build();
    assertThat(metadata.getIssuer()).isEqualTo(new Issuer(OP));
  }

  @Test
  void missingRequiredParametersFails() {
    final OpenIdProviderMetadataBuilder builder = new OpenIdProviderMetadataBuilder(new Issuer(OP));
    assertThat(builder.toMap()).containsOnlyKeys("issuer");
    assertThatThrownBy(builder::build).isInstanceOf(IllegalStateException.class);
    builder.jwksUri(URI.create(OP + "/jwks"));
    assertThatThrownBy(builder::build).isInstanceOf(IllegalStateException.class);
    builder.jwksUri(null).subjectTypesSupported(List.of(SubjectType.PUBLIC));
    assertThatThrownBy(builder::build).isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(builder::buildMap).isInstanceOf(IllegalStateException.class);
  }

  @Test
  void buildMapGivesOnlyAssignedParameters() {
    final OpenIdProviderMetadataBuilder builder = new OpenIdProviderMetadataBuilder(new Issuer(OP))
        .subjectTypesSupported(List.of(SubjectType.PUBLIC))
        .jwksUri(URI.create(OP + "/jwks"))
        .claimsParameterSupported(false);

    // Nimbus adds request_uri_parameter_supported and drops claims_parameter_supported=false
    assertThat(builder.build().toJSONObject())
        .containsKey("request_uri_parameter_supported")
        .doesNotContainKey("claims_parameter_supported");

    final Map<String, Object> map = builder.buildMap();
    assertThat(map).isEqualTo(builder.toMap())
        .containsEntry("claims_parameter_supported", false)
        .doesNotContainKey("request_uri_parameter_supported");
  }

}
