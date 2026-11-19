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
import com.nimbusds.oauth2.sdk.ParseException;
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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.oidc.nimbus.claims.ParameterConstants;

import java.net.URI;
import java.util.List;
import java.util.Objects;

/**
 * Builder for OpenID Provider metadata ({@code openid_provider}, OpenID Federation 1.0, Section 5.1.3).
 * <p>
 * The builder has methods for the parameters of OpenID Connect Discovery 1.0, Section 3, that are used in a
 * federation, for {@code code_challenge_methods_supported} (RFC 8414), for the OpenID Federation parameters
 * {@code client_registration_types_supported} and {@code federation_registration_endpoint}, and for the discovery
 * parameters of the OIDC Sweden Authentication Request Parameter Extensions. Other parameters are set with
 * {@link #parameter(String, Object)}.
 * </p>
 *
 * @author Martin Lindström
 */
public class OpenIdProviderMetadataBuilder
    extends AbstractMetadataBuilder<OpenIdProviderMetadataBuilder, OIDCProviderMetadata> {

  /**
   * Constructor.
   *
   * @param issuer the issuer identifier of the OpenID Provider
   */
  public OpenIdProviderMetadataBuilder(final @NonNull Issuer issuer) {
    this.parameter("issuer", Objects.requireNonNull(issuer, "issuer must not be null").getValue());
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull OpenIdProviderMetadataBuilder self() {
    return this;
  }

  /**
   * Builds the Nimbus metadata object. Parameters that the Nimbus SDK does not know are kept as custom parameters.
   * The Nimbus SDK requires {@code subject_types_supported} and one of {@code jwks}, {@code jwks_uri} and
   * {@code signed_jwks_uri}.
   */
  @Override
  public @NonNull OIDCProviderMetadata build() {
    try {
      return OIDCProviderMetadata.parse(new JSONObject(this.toMap()));
    }
    catch (final ParseException e) {
      throw new IllegalStateException("Invalid OpenID Provider metadata: " + e.getMessage(), e);
    }
  }

  /**
   * Sets {@code authorization_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder authorizationEndpoint(final @Nullable URI uri) {
    return this.parameter("authorization_endpoint", toString(uri));
  }

  /**
   * Sets {@code token_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder tokenEndpoint(final @Nullable URI uri) {
    return this.parameter("token_endpoint", toString(uri));
  }

  /**
   * Sets {@code userinfo_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder userinfoEndpoint(final @Nullable URI uri) {
    return this.parameter("userinfo_endpoint", toString(uri));
  }

  /**
   * Sets {@code end_session_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder endSessionEndpoint(final @Nullable URI uri) {
    return this.parameter("end_session_endpoint", toString(uri));
  }

  /**
   * Sets {@code federation_registration_endpoint} (OpenID Federation 1.0, Section 5.1.3). The Nimbus metadata object
   * keeps it only when {@code client_registration_types_supported} contains {@code explicit}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder federationRegistrationEndpoint(final @Nullable URI uri) {
    return this.parameter("federation_registration_endpoint", toString(uri));
  }

  /**
   * Sets {@code client_registration_types_supported} (OpenID Federation 1.0, Section 5.1.3).
   *
   * @param types the client registration types
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder clientRegistrationTypesSupported(
      final @Nullable List<ClientRegistrationType> types) {
    return this.parameter("client_registration_types_supported", toList(types, ClientRegistrationType::getValue));
  }

  /**
   * Sets {@code scopes_supported}.
   *
   * @param scope the supported scope values
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder scopesSupported(final @Nullable Scope scope) {
    return this.parameter("scopes_supported", scope == null ? null : scope.toStringList());
  }

  /**
   * Sets {@code claims_supported}.
   *
   * @param claims the supported claim names
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder claimsSupported(final @Nullable List<String> claims) {
    return this.parameter("claims_supported", toList(claims, claim -> claim));
  }

  /**
   * Sets {@code response_types_supported}.
   *
   * @param responseTypes the supported response types
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder responseTypesSupported(
      final @Nullable List<ResponseType> responseTypes) {
    return this.parameter("response_types_supported", toList(responseTypes, ResponseType::toString));
  }

  /**
   * Sets {@code response_modes_supported}.
   *
   * @param responseModes the supported response modes
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder responseModesSupported(
      final @Nullable List<ResponseMode> responseModes) {
    return this.parameter("response_modes_supported", toList(responseModes, ResponseMode::getValue));
  }

  /**
   * Sets {@code grant_types_supported}.
   *
   * @param grantTypes the supported grant types
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder grantTypesSupported(final @Nullable List<GrantType> grantTypes) {
    return this.parameter("grant_types_supported", toList(grantTypes, GrantType::getValue));
  }

  /**
   * Sets {@code acr_values_supported}.
   *
   * @param acrs the supported ACR values
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder acrValuesSupported(final @Nullable List<ACR> acrs) {
    return this.parameter("acr_values_supported", toList(acrs, ACR::getValue));
  }

  /**
   * Sets {@code subject_types_supported}.
   *
   * @param subjectTypes the supported subject types
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder subjectTypesSupported(
      final @Nullable List<SubjectType> subjectTypes) {
    return this.parameter("subject_types_supported", toList(subjectTypes, SubjectType::toString));
  }

  /**
   * Sets {@code token_endpoint_auth_methods_supported}.
   *
   * @param methods the supported client authentication methods
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder tokenEndpointAuthMethodsSupported(
      final @Nullable List<ClientAuthenticationMethod> methods) {
    return this.parameter("token_endpoint_auth_methods_supported",
        toList(methods, ClientAuthenticationMethod::getValue));
  }

  /**
   * Sets {@code token_endpoint_auth_signing_alg_values_supported}.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder tokenEndpointAuthSigningAlgValuesSupported(
      final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("token_endpoint_auth_signing_alg_values_supported",
        toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code id_token_signing_alg_values_supported}.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder idTokenSigningAlgValuesSupported(
      final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("id_token_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code id_token_encryption_alg_values_supported}.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder idTokenEncryptionAlgValuesSupported(
      final @Nullable List<JWEAlgorithm> algorithms) {
    return this.parameter("id_token_encryption_alg_values_supported", toList(algorithms, JWEAlgorithm::getName));
  }

  /**
   * Sets {@code id_token_encryption_enc_values_supported}.
   *
   * @param methods the supported encryption methods
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder idTokenEncryptionEncValuesSupported(
      final @Nullable List<EncryptionMethod> methods) {
    return this.parameter("id_token_encryption_enc_values_supported", toList(methods, EncryptionMethod::getName));
  }

  /**
   * Sets {@code userinfo_signing_alg_values_supported}.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder userinfoSigningAlgValuesSupported(
      final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("userinfo_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code userinfo_encryption_alg_values_supported}.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder userinfoEncryptionAlgValuesSupported(
      final @Nullable List<JWEAlgorithm> algorithms) {
    return this.parameter("userinfo_encryption_alg_values_supported", toList(algorithms, JWEAlgorithm::getName));
  }

  /**
   * Sets {@code userinfo_encryption_enc_values_supported}.
   *
   * @param methods the supported encryption methods
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder userinfoEncryptionEncValuesSupported(
      final @Nullable List<EncryptionMethod> methods) {
    return this.parameter("userinfo_encryption_enc_values_supported", toList(methods, EncryptionMethod::getName));
  }

  /**
   * Sets {@code request_object_signing_alg_values_supported}.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder requestObjectSigningAlgValuesSupported(
      final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("request_object_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code request_object_encryption_alg_values_supported}.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder requestObjectEncryptionAlgValuesSupported(
      final @Nullable List<JWEAlgorithm> algorithms) {
    return this.parameter("request_object_encryption_alg_values_supported",
        toList(algorithms, JWEAlgorithm::getName));
  }

  /**
   * Sets {@code request_object_encryption_enc_values_supported}.
   *
   * @param methods the supported encryption methods
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder requestObjectEncryptionEncValuesSupported(
      final @Nullable List<EncryptionMethod> methods) {
    return this.parameter("request_object_encryption_enc_values_supported",
        toList(methods, EncryptionMethod::getName));
  }

  /**
   * Sets {@code code_challenge_methods_supported} (RFC 8414).
   *
   * @param methods the supported code challenge methods
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder codeChallengeMethodsSupported(
      final @Nullable List<CodeChallengeMethod> methods) {
    return this.parameter("code_challenge_methods_supported", toList(methods, CodeChallengeMethod::getValue));
  }

  /**
   * Sets {@code claims_parameter_supported}.
   *
   * @param supported whether the {@code claims} parameter is supported
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder claimsParameterSupported(final @Nullable Boolean supported) {
    return this.parameter("claims_parameter_supported", supported);
  }

  /**
   * Sets {@code request_parameter_supported}.
   *
   * @param supported whether the {@code request} parameter is supported
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder requestParameterSupported(final @Nullable Boolean supported) {
    return this.parameter("request_parameter_supported", supported);
  }

  /**
   * Sets {@code request_uri_parameter_supported}.
   *
   * @param supported whether the {@code request_uri} parameter is supported
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder requestUriParameterSupported(final @Nullable Boolean supported) {
    return this.parameter("request_uri_parameter_supported", supported);
  }

  /**
   * Sets {@code require_request_uri_registration}.
   *
   * @param required whether request URIs must be registered
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder requireRequestUriRegistration(final @Nullable Boolean required) {
    return this.parameter("require_request_uri_registration", required);
  }

  /**
   * Sets {@code ui_locales_supported}.
   *
   * @param languageTags the supported language tags, for example {@code sv} and {@code en}
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder uiLocalesSupported(final @Nullable List<String> languageTags) {
    return this.parameter("ui_locales_supported", toList(languageTags, tag -> tag));
  }

  /**
   * Sets {@code claims_locales_supported}.
   *
   * @param languageTags the supported language tags
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder claimsLocalesSupported(final @Nullable List<String> languageTags) {
    return this.parameter("claims_locales_supported", toList(languageTags, tag -> tag));
  }

  /**
   * Sets {@code service_documentation}.
   *
   * @param uri the URI of the service documentation
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder serviceDocumentation(final @Nullable URI uri) {
    return this.parameter("service_documentation", toString(uri));
  }

  /**
   * Sets {@code op_policy_uri}.
   *
   * @param uri the policy URI
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder opPolicyUri(final @Nullable URI uri) {
    return this.parameter("op_policy_uri", toString(uri));
  }

  /**
   * Sets {@code op_tos_uri}.
   *
   * @param uri the terms of service URI
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder opTosUri(final @Nullable URI uri) {
    return this.parameter("op_tos_uri", toString(uri));
  }

  /**
   * Sets {@code https://id.oidc.se/disco/userMessageSupported} (OIDC Sweden Authentication Request Parameter
   * Extensions, Section 3.1.1).
   *
   * @param supported whether the user message request parameter is supported
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder userMessageSupported(final @Nullable Boolean supported) {
    return this.parameter(ParameterConstants.USER_MESSAGE_SUPPORTED_PARAM_NAME, supported);
  }

  /**
   * Sets {@code https://id.oidc.se/disco/userMessageSupportedMimeTypes} (OIDC Sweden Authentication Request Parameter
   * Extensions, Section 3.1.2).
   *
   * @param mimeTypes the supported MIME types of user messages
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder userMessageSupportedMimeTypes(final @Nullable List<String> mimeTypes) {
    return this.parameter(ParameterConstants.USER_MESSAGE_SUPPORTED_MIMETYPES_PARAM_NAME, toList(mimeTypes, m -> m));
  }

  /**
   * Sets {@code https://id.oidc.se/disco/authnProviderSupported} (OIDC Sweden Authentication Request Parameter
   * Extensions, Section 3.2).
   *
   * @param supported whether the requested authentication provider parameter is supported
   * @return this builder
   */
  public @NonNull OpenIdProviderMetadataBuilder authnProviderSupported(final @Nullable Boolean supported) {
    return this.parameter(ParameterConstants.REQUESTED_PROVIDER_SUPPORTED_PARAM_NAME, supported);
  }

}
