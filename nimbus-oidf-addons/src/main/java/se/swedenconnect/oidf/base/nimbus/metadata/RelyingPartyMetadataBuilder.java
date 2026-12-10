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
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.federation.registration.ClientRegistrationType;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.List;

/**
 * Builder for OpenID Connect Relying Party metadata ({@code openid_relying_party}, OpenID Federation 1.0, Section
 * 5.1.2).
 * <p>
 * The builder has methods for the parameters of OpenID Connect Dynamic Client Registration 1.0, Section 2, that are
 * used in a federation, for {@code client_registration_types}, and for the RP choices parameters
 * {@code id_token_signing_alg_values_supported} and {@code userinfo_signing_alg_values_supported}. Other parameters
 * are set with {@link #parameter(String, Object)}.
 * </p>
 *
 * @author Martin Lindström
 */
public class RelyingPartyMetadataBuilder
    extends AbstractMetadataBuilder<RelyingPartyMetadataBuilder, OIDCClientMetadata> {

  /** {@inheritDoc} */
  @Override
  protected @NonNull RelyingPartyMetadataBuilder self() {
    return this;
  }

  /**
   * Builds the Nimbus metadata object. Parameters that the Nimbus SDK does not know are kept as custom fields.
   */
  @Override
  public @NonNull OIDCClientMetadata build() {
    try {
      return OIDCClientMetadata.parse(new JSONObject(this.toMap()));
    }
    catch (final ParseException e) {
      throw new IllegalStateException("Invalid Relying Party metadata: " + e.getMessage(), e);
    }
  }

  /**
   * Sets {@code redirect_uris}.
   *
   * @param redirectUris the redirection URIs
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder redirectUris(final @Nullable List<URI> redirectUris) {
    return this.parameter("redirect_uris", toList(redirectUris, URI::toString));
  }

  /**
   * Sets {@code response_types}.
   *
   * @param responseTypes the response types
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder responseTypes(final @Nullable List<ResponseType> responseTypes) {
    return this.parameter("response_types", toList(responseTypes, ResponseType::toString));
  }

  /**
   * Sets {@code grant_types}.
   *
   * @param grantTypes the grant types
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder grantTypes(final @Nullable List<GrantType> grantTypes) {
    return this.parameter("grant_types", toList(grantTypes, GrantType::getValue));
  }

  /**
   * Sets {@code client_registration_types} (OpenID Federation 1.0, Section 5.1.2).
   *
   * @param clientRegistrationTypes the client registration types
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder clientRegistrationTypes(
      final @Nullable List<ClientRegistrationType> clientRegistrationTypes) {
    return this.parameter("client_registration_types",
        toList(clientRegistrationTypes, ClientRegistrationType::getValue));
  }

  /**
   * Sets {@code client_name}.
   *
   * @param clientName the client name
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder clientName(final @Nullable String clientName) {
    return this.parameter("client_name", clientName);
  }

  /**
   * Sets {@code client_name} for a language.
   *
   * @param clientName the client name
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder clientName(
      final @Nullable String clientName, final @NonNull String languageTag) {
    return this.parameter("client_name", languageTag, clientName);
  }

  /**
   * Sets {@code client_uri}.
   *
   * @param clientUri the client URI
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder clientUri(final @Nullable URI clientUri) {
    return this.parameter("client_uri", toString(clientUri));
  }

  /**
   * Sets {@code client_uri} for a language.
   *
   * @param clientUri the client URI
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder clientUri(
      final @Nullable URI clientUri, final @NonNull String languageTag) {
    return this.parameter("client_uri", languageTag, toString(clientUri));
  }

  /**
   * Sets {@code tos_uri}.
   *
   * @param tosUri the terms of service URI
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder tosUri(final @Nullable URI tosUri) {
    return this.parameter("tos_uri", toString(tosUri));
  }

  /**
   * Sets {@code subject_type}.
   *
   * @param subjectType the subject type
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder subjectType(final @Nullable SubjectType subjectType) {
    return this.parameter("subject_type", subjectType == null ? null : subjectType.toString());
  }

  /**
   * Sets {@code sector_identifier_uri}.
   *
   * @param sectorIdentifierUri the sector identifier URI
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder sectorIdentifierUri(final @Nullable URI sectorIdentifierUri) {
    return this.parameter("sector_identifier_uri", toString(sectorIdentifierUri));
  }

  /**
   * Sets {@code token_endpoint_auth_method}.
   *
   * @param method the client authentication method
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder tokenEndpointAuthMethod(
      final @Nullable ClientAuthenticationMethod method) {
    return this.parameter("token_endpoint_auth_method", toString(method));
  }

  /**
   * Sets {@code token_endpoint_auth_signing_alg}.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder tokenEndpointAuthSigningAlg(final @Nullable JWSAlgorithm algorithm) {
    return this.parameter("token_endpoint_auth_signing_alg", toString(algorithm));
  }

  /**
   * Sets {@code scope}.
   *
   * @param scope the scope values
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder scope(final @Nullable Scope scope) {
    return this.parameter("scope", scope == null ? null : scope.toString());
  }

  /**
   * Sets {@code default_acr_values}.
   *
   * @param acrs the default ACR values
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder defaultAcrValues(final @Nullable List<ACR> acrs) {
    return this.parameter("default_acr_values", toList(acrs, ACR::getValue));
  }

  /**
   * Sets {@code default_max_age}.
   *
   * @param defaultMaxAge the default maximum authentication age, in seconds
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder defaultMaxAge(final @Nullable Integer defaultMaxAge) {
    return this.parameter("default_max_age", defaultMaxAge);
  }

  /**
   * Sets {@code require_auth_time}.
   *
   * @param requireAuthTime whether the {@code auth_time} claim is required
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder requireAuthTime(final @Nullable Boolean requireAuthTime) {
    return this.parameter("require_auth_time", requireAuthTime);
  }

  /**
   * Sets {@code request_uris}.
   *
   * @param requestUris the request URIs
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder requestUris(final @Nullable List<URI> requestUris) {
    return this.parameter("request_uris", toList(requestUris, URI::toString));
  }

  /**
   * Sets {@code initiate_login_uri}.
   *
   * @param initiateLoginUri the URI that a third party can use to initiate a login
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder initiateLoginUri(final @Nullable URI initiateLoginUri) {
    return this.parameter("initiate_login_uri", toString(initiateLoginUri));
  }

  /**
   * Sets {@code post_logout_redirect_uris}.
   *
   * @param uris the post logout redirection URIs
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder postLogoutRedirectUris(final @Nullable List<URI> uris) {
    return this.parameter("post_logout_redirect_uris", toList(uris, URI::toString));
  }

  /**
   * Sets {@code id_token_signed_response_alg}.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder idTokenSignedResponseAlg(final @Nullable JWSAlgorithm algorithm) {
    return this.parameter("id_token_signed_response_alg", toString(algorithm));
  }

  /**
   * Sets {@code id_token_encrypted_response_alg}.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder idTokenEncryptedResponseAlg(final @Nullable JWEAlgorithm algorithm) {
    return this.parameter("id_token_encrypted_response_alg", toString(algorithm));
  }

  /**
   * Sets {@code id_token_encrypted_response_enc}.
   *
   * @param method the encryption method
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder idTokenEncryptedResponseEnc(final @Nullable EncryptionMethod method) {
    return this.parameter("id_token_encrypted_response_enc", toString(method));
  }

  /**
   * Sets {@code userinfo_signed_response_alg}.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder userinfoSignedResponseAlg(final @Nullable JWSAlgorithm algorithm) {
    return this.parameter("userinfo_signed_response_alg", toString(algorithm));
  }

  /**
   * Sets {@code userinfo_encrypted_response_alg}.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder userinfoEncryptedResponseAlg(final @Nullable JWEAlgorithm algorithm) {
    return this.parameter("userinfo_encrypted_response_alg", toString(algorithm));
  }

  /**
   * Sets {@code userinfo_encrypted_response_enc}.
   *
   * @param method the encryption method
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder userinfoEncryptedResponseEnc(final @Nullable EncryptionMethod method) {
    return this.parameter("userinfo_encrypted_response_enc", toString(method));
  }

  /**
   * Sets {@code request_object_signing_alg}.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder requestObjectSigningAlg(final @Nullable JWSAlgorithm algorithm) {
    return this.parameter("request_object_signing_alg", toString(algorithm));
  }

  /**
   * Sets {@code request_object_encryption_alg}.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder requestObjectEncryptionAlg(final @Nullable JWEAlgorithm algorithm) {
    return this.parameter("request_object_encryption_alg", toString(algorithm));
  }

  /**
   * Sets {@code request_object_encryption_enc}.
   *
   * @param method the encryption method
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder requestObjectEncryptionEnc(final @Nullable EncryptionMethod method) {
    return this.parameter("request_object_encryption_enc", toString(method));
  }

  /**
   * Sets {@code id_token_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0.
   *
   * @param algorithms the algorithms
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder idTokenSigningAlgValuesSupported(
      final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("id_token_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code userinfo_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0.
   *
   * @param algorithms the algorithms
   * @return this builder
   */
  public @NonNull RelyingPartyMetadataBuilder userinfoSigningAlgValuesSupported(
      final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("userinfo_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

}
