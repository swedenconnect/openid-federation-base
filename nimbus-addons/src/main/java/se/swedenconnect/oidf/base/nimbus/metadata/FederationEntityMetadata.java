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
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Federation entity metadata ({@code federation_entity}, OpenID Federation 1.0, Section 5.1.1).
 * <p>
 * The {@link com.nimbusds.openid.connect.sdk.federation.entities.FederationEntityMetadata} of the Nimbus SDK follows an
 * earlier draft of the specification. It lacks the endpoints {@code federation_trust_mark_endpoint},
 * {@code federation_trust_mark_list_endpoint} and {@code federation_historical_keys_endpoint}, the parameter
 * {@code endpoint_auth_signing_alg_values_supported}, most of the informational parameters of Section 5.2.2 and the
 * JWK Set parameters of Section 5.2.1, and it drops every parameter it does not know. This class adds them, and keeps
 * other parameters, such as values for a language ({@code display_name#sv}), as custom parameters.
 * </p>
 * <p>
 * Create it with {@link FederationEntityMetadataBuilder}, or parse it with {@link #parse(Map)}.
 * </p>
 *
 * @author Martin Lindström
 */
public class FederationEntityMetadata
    extends com.nimbusds.openid.connect.sdk.federation.entities.FederationEntityMetadata {

  /** The parameters held by typed fields, here or in the Nimbus class. */
  private static final Set<String> TYPED_PARAMETERS = Set.of(
      "federation_fetch_endpoint", "federation_list_endpoint", "federation_resolve_endpoint",
      "federation_trust_mark_status_endpoint", "federation_trust_mark_list_endpoint",
      "federation_trust_mark_endpoint", "federation_historical_keys_endpoint",
      "endpoint_auth_signing_alg_values_supported", "organization_name",
      AbstractMetadataBuilder.ORGANIZATION_IDENTIFIER, "organization_uri", "display_name", "description", "keywords",
      "contacts", "logo_uri", "policy_uri", "information_uri", "homepage_uri", "jwks", "jwks_uri", "signed_jwks_uri");

  private @Nullable URI federationTrustMarkListEndpointURI;
  private @Nullable URI federationTrustMarkEndpointURI;
  private @Nullable URI federationHistoricalKeysEndpointURI;
  private @Nullable List<JWSAlgorithm> endpointAuthSigningAlgs;
  private @Nullable String organizationIdentifier;
  private @Nullable URI organizationURI;
  private @Nullable String displayName;
  private @Nullable String description;
  private @Nullable List<String> keywords;
  private @Nullable URI informationURI;
  private @Nullable JWKSet jwkSet;
  private @Nullable URI jwkSetURI;
  private @Nullable URI signedJwkSetURI;

  /** Parameters without a typed field. */
  private final @NonNull Map<String, Object> customParameters = new LinkedHashMap<>();

  /**
   * Gets {@code federation_trust_mark_list_endpoint}.
   *
   * @return the endpoint URI, or {@code null}
   */
  public @Nullable URI getFederationTrustMarkListEndpointURI() {
    return this.federationTrustMarkListEndpointURI;
  }

  /**
   * Sets {@code federation_trust_mark_list_endpoint}.
   *
   * @param uri the endpoint URI
   */
  public void setFederationTrustMarkListEndpointURI(final @Nullable URI uri) {
    this.federationTrustMarkListEndpointURI = uri;
  }

  /**
   * Gets {@code federation_trust_mark_endpoint}.
   *
   * @return the endpoint URI, or {@code null}
   */
  public @Nullable URI getFederationTrustMarkEndpointURI() {
    return this.federationTrustMarkEndpointURI;
  }

  /**
   * Sets {@code federation_trust_mark_endpoint}.
   *
   * @param uri the endpoint URI
   */
  public void setFederationTrustMarkEndpointURI(final @Nullable URI uri) {
    this.federationTrustMarkEndpointURI = uri;
  }

  /**
   * Gets {@code federation_historical_keys_endpoint}.
   *
   * @return the endpoint URI, or {@code null}
   */
  public @Nullable URI getFederationHistoricalKeysEndpointURI() {
    return this.federationHistoricalKeysEndpointURI;
  }

  /**
   * Sets {@code federation_historical_keys_endpoint}.
   *
   * @param uri the endpoint URI
   */
  public void setFederationHistoricalKeysEndpointURI(final @Nullable URI uri) {
    this.federationHistoricalKeysEndpointURI = uri;
  }

  /**
   * Gets {@code endpoint_auth_signing_alg_values_supported}.
   *
   * @return the algorithms, or {@code null}
   */
  public @Nullable List<JWSAlgorithm> getEndpointAuthSigningAlgs() {
    return this.endpointAuthSigningAlgs;
  }

  /**
   * Sets {@code endpoint_auth_signing_alg_values_supported}.
   *
   * @param algorithms the algorithms
   */
  public void setEndpointAuthSigningAlgs(final @Nullable List<JWSAlgorithm> algorithms) {
    this.endpointAuthSigningAlgs = algorithms == null ? null : List.copyOf(algorithms);
  }

  /**
   * Gets {@code organization_identifier} (OpenID Federation Organization Identifier Metadata Parameter 1.0).
   *
   * @return the organization identifier, or {@code null}
   */
  public @Nullable String getOrganizationIdentifier() {
    return this.organizationIdentifier;
  }

  /**
   * Sets {@code organization_identifier}.
   *
   * @param organizationIdentifier the organization identifier
   */
  public void setOrganizationIdentifier(final @Nullable String organizationIdentifier) {
    this.organizationIdentifier = organizationIdentifier;
  }

  /**
   * Gets {@code organization_uri}.
   *
   * @return the URI, or {@code null}
   */
  public @Nullable URI getOrganizationURI() {
    return this.organizationURI;
  }

  /**
   * Sets {@code organization_uri}.
   *
   * @param uri the URI
   */
  public void setOrganizationURI(final @Nullable URI uri) {
    this.organizationURI = uri;
  }

  /**
   * Gets {@code display_name} without language. Values for a language are custom parameters, for example
   * {@code display_name#sv}.
   *
   * @return the display name, or {@code null}
   */
  public @Nullable String getDisplayName() {
    return this.displayName;
  }

  /**
   * Sets {@code display_name}.
   *
   * @param displayName the display name
   */
  public void setDisplayName(final @Nullable String displayName) {
    this.displayName = displayName;
  }

  /**
   * Gets {@code description} without language.
   *
   * @return the description, or {@code null}
   */
  public @Nullable String getDescription() {
    return this.description;
  }

  /**
   * Sets {@code description}.
   *
   * @param description the description
   */
  public void setDescription(final @Nullable String description) {
    this.description = description;
  }

  /**
   * Gets {@code keywords}.
   *
   * @return the keywords, or {@code null}
   */
  public @Nullable List<String> getKeywords() {
    return this.keywords;
  }

  /**
   * Sets {@code keywords}.
   *
   * @param keywords the keywords
   */
  public void setKeywords(final @Nullable List<String> keywords) {
    this.keywords = keywords == null ? null : List.copyOf(keywords);
  }

  /**
   * Gets {@code information_uri}.
   *
   * @return the URI, or {@code null}
   */
  public @Nullable URI getInformationURI() {
    return this.informationURI;
  }

  /**
   * Sets {@code information_uri}.
   *
   * @param uri the URI
   */
  public void setInformationURI(final @Nullable URI uri) {
    this.informationURI = uri;
  }

  /**
   * Gets {@code jwks}.
   *
   * @return the JWK Set, or {@code null}
   */
  public @Nullable JWKSet getJWKSet() {
    return this.jwkSet;
  }

  /**
   * Sets {@code jwks}. Only the public keys are included in the JSON.
   *
   * @param jwkSet the JWK Set
   */
  public void setJWKSet(final @Nullable JWKSet jwkSet) {
    this.jwkSet = jwkSet;
  }

  /**
   * Gets {@code jwks_uri}.
   *
   * @return the URI, or {@code null}
   */
  public @Nullable URI getJWKSetURI() {
    return this.jwkSetURI;
  }

  /**
   * Sets {@code jwks_uri}.
   *
   * @param uri the URI
   */
  public void setJWKSetURI(final @Nullable URI uri) {
    this.jwkSetURI = uri;
  }

  /**
   * Gets {@code signed_jwks_uri}.
   *
   * @return the URI, or {@code null}
   */
  public @Nullable URI getSignedJWKSetURI() {
    return this.signedJwkSetURI;
  }

  /**
   * Sets {@code signed_jwks_uri}.
   *
   * @param uri the URI
   */
  public void setSignedJWKSetURI(final @Nullable URI uri) {
    this.signedJwkSetURI = uri;
  }

  /**
   * Gets a parameter that has no typed field, for example a value for a language such as {@code display_name#sv}.
   *
   * @param name the parameter name
   * @return the value, or {@code null}
   */
  public @Nullable Object getCustomParameter(final @NonNull String name) {
    return this.customParameters.get(name);
  }

  /**
   * Gets the parameters that have no typed field.
   *
   * @return the parameters, by name
   */
  public @NonNull Map<String, Object> getCustomParameters() {
    return new LinkedHashMap<>(this.customParameters);
  }

  /**
   * Sets a parameter that has no typed field. A {@code null} value removes it.
   *
   * @param name the parameter name
   * @param value the value, which must be a JSON value
   * @throws IllegalArgumentException if the parameter has a typed field
   */
  public void setCustomParameter(final @NonNull String name, final @Nullable Object value) {
    if (TYPED_PARAMETERS.contains(Objects.requireNonNull(name, "name must not be null"))) {
      throw new IllegalArgumentException("'%s' is set with its own setter".formatted(name));
    }
    if (value == null) {
      this.customParameters.remove(name);
    }
    else {
      this.customParameters.put(name, value);
    }
  }

  /**
   * Gives the metadata as JSON, including the parameters added by this class and the custom parameters.
   */
  @Override
  public @NonNull JSONObject toJSONObject() {
    final JSONObject json = new JSONObject();
    json.putAll(this.customParameters);
    json.putAll(super.toJSONObject());
    putIfSet(json, "federation_trust_mark_list_endpoint", this.federationTrustMarkListEndpointURI);
    putIfSet(json, "federation_trust_mark_endpoint", this.federationTrustMarkEndpointURI);
    putIfSet(json, "federation_historical_keys_endpoint", this.federationHistoricalKeysEndpointURI);
    if (this.endpointAuthSigningAlgs != null) {
      json.put("endpoint_auth_signing_alg_values_supported",
          this.endpointAuthSigningAlgs.stream().map(JWSAlgorithm::getName).toList());
    }
    putIfSet(json, AbstractMetadataBuilder.ORGANIZATION_IDENTIFIER, this.organizationIdentifier);
    putIfSet(json, "organization_uri", this.organizationURI);
    putIfSet(json, "display_name", this.displayName);
    putIfSet(json, "description", this.description);
    putIfSet(json, "keywords", this.keywords);
    putIfSet(json, "information_uri", this.informationURI);
    if (this.jwkSet != null) {
      json.put("jwks", this.jwkSet.toPublicJWKSet().toJSONObject(true));
    }
    putIfSet(json, "jwks_uri", this.jwkSetURI);
    putIfSet(json, "signed_jwks_uri", this.signedJwkSetURI);
    return json;
  }

  /**
   * Gives the metadata as JSON.
   *
   * @return the metadata, with parameter names as keys
   */
  public @NonNull Map<String, Object> toMap() {
    return this.toJSONObject();
  }

  /**
   * Parses federation entity metadata.
   *
   * @param metadata the metadata, with parameter names as keys
   * @return the metadata object
   * @throws ParseException if a parameter has an invalid value
   */
  public static @NonNull FederationEntityMetadata parse(final @NonNull Map<String, Object> metadata)
      throws ParseException {
    final JSONObject json = new JSONObject(metadata);
    final FederationEntityMetadata result = new FederationEntityMetadata();
    result.setFederationFetchEndpointURI(JSONObjectUtils.getURI(json, "federation_fetch_endpoint", null));
    result.setFederationListEndpointURI(JSONObjectUtils.getURI(json, "federation_list_endpoint", null));
    result.setFederationResolveEndpointURI(JSONObjectUtils.getURI(json, "federation_resolve_endpoint", null));
    result.setFederationTrustMarkStatusEndpointURI(
        JSONObjectUtils.getURI(json, "federation_trust_mark_status_endpoint", null));
    result.setFederationTrustMarkListEndpointURI(
        JSONObjectUtils.getURI(json, "federation_trust_mark_list_endpoint", null));
    result.setFederationTrustMarkEndpointURI(JSONObjectUtils.getURI(json, "federation_trust_mark_endpoint", null));
    result.setFederationHistoricalKeysEndpointURI(
        JSONObjectUtils.getURI(json, "federation_historical_keys_endpoint", null));
    final List<String> algorithms =
        JSONObjectUtils.getStringList(json, "endpoint_auth_signing_alg_values_supported", null);
    if (algorithms != null) {
      result.setEndpointAuthSigningAlgs(algorithms.stream().map(JWSAlgorithm::parse).toList());
    }
    result.setOrganizationName(JSONObjectUtils.getString(json, "organization_name", null));
    result.setOrganizationIdentifier(
        JSONObjectUtils.getString(json, AbstractMetadataBuilder.ORGANIZATION_IDENTIFIER, null));
    result.setOrganizationURI(JSONObjectUtils.getURI(json, "organization_uri", null));
    result.setDisplayName(JSONObjectUtils.getString(json, "display_name", null));
    result.setDescription(JSONObjectUtils.getString(json, "description", null));
    result.setKeywords(JSONObjectUtils.getStringList(json, "keywords", null));
    result.setContacts(JSONObjectUtils.getStringList(json, "contacts", null));
    result.setLogoURI(JSONObjectUtils.getURI(json, "logo_uri", null));
    result.setPolicyURI(JSONObjectUtils.getURI(json, "policy_uri", null));
    result.setInformationURI(JSONObjectUtils.getURI(json, "information_uri", null));
    result.setHomepageURI(JSONObjectUtils.getURI(json, "homepage_uri", null));
    final JSONObject jwks = JSONObjectUtils.getJSONObject(json, "jwks", null);
    if (jwks != null) {
      try {
        result.setJWKSet(JWKSet.parse(jwks));
      }
      catch (final java.text.ParseException e) {
        throw new ParseException("Invalid jwks: " + e.getMessage(), e);
      }
    }
    result.setJWKSetURI(JSONObjectUtils.getURI(json, "jwks_uri", null));
    result.setSignedJWKSetURI(JSONObjectUtils.getURI(json, "signed_jwks_uri", null));
    for (final Map.Entry<String, Object> parameter : json.entrySet()) {
      if (!TYPED_PARAMETERS.contains(parameter.getKey())) {
        result.setCustomParameter(parameter.getKey(), parameter.getValue());
      }
    }
    return result;
  }

  /**
   * Parses federation entity metadata. Hides the method of the Nimbus class, so that this class is returned.
   *
   * @param jsonObject the metadata
   * @return the metadata object
   * @throws ParseException if a parameter has an invalid value
   */
  public static @NonNull FederationEntityMetadata parse(final @NonNull JSONObject jsonObject)
      throws ParseException {
    return parse((Map<String, Object>) jsonObject);
  }

  /**
   * Parses federation entity metadata from a JSON string. Hides the method of the Nimbus class, so that this class is
   * returned.
   *
   * @param json the metadata as a JSON string
   * @return the metadata object
   * @throws ParseException if the string is not a JSON object, or a parameter has an invalid value
   */
  public static @NonNull FederationEntityMetadata parse(final @NonNull String json) throws ParseException {
    return parse(JSONObjectUtils.parse(json));
  }

  /**
   * Puts a value into a JSON object if it is set. A URI is put as a string.
   *
   * @param json the JSON object
   * @param name the member name
   * @param value the value, may be {@code null}
   */
  private static void putIfSet(
      final @NonNull JSONObject json, final @NonNull String name, final @Nullable Object value) {
    if (value != null) {
      json.put(name, value instanceof final URI uri ? uri.toString() : value);
    }
  }

}
