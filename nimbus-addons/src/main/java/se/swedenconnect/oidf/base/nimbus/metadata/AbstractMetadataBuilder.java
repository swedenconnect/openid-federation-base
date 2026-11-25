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

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.oauth2.sdk.id.Identifier;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * Base class for the metadata builders. It holds the parameters that apply to all entity types (OpenID Federation
 * 1.0, Sections 5.2.1 and 5.2.2), and any other parameter through {@link #parameter(String, Object)}.
 * <p>
 * The parameters are kept as JSON values. {@link #buildMap()} checks the metadata and gives it as JSON, for use in
 * statements, {@link #toMap()} gives it without checks, for incomplete metadata, and {@link #build()} gives the
 * corresponding Nimbus object.
 * </p>
 * <p>
 * Parameters that take human-readable values may be given for a language, which gives a parameter name such as
 * {@code display_name#sv}.
 * </p>
 *
 * @param <B> the type of the builder
 * @param <T> the type of the built metadata object
 * @author Martin Lindström
 */
public abstract class AbstractMetadataBuilder<B extends AbstractMetadataBuilder<B, T>, T> {

  /** The organization identifier parameter, defined by OpenID Federation Organization Identifier (OIDC Sweden). */
  public static final String ORGANIZATION_IDENTIFIER = "organization_identifier";

  /** The parameters, as JSON values. */
  private final Map<String, Object> parameters = new LinkedHashMap<>();

  /**
   * Gives this builder, as its own type.
   *
   * @return this builder
   */
  protected abstract @NonNull B self();

  /**
   * Builds the Nimbus metadata object.
   *
   * @return the metadata object
   * @throws IllegalStateException if a required parameter is missing, or a parameter has an invalid value
   */
  public abstract @NonNull T build();

  /**
   * Checks the metadata in the same way as {@link #build()}, and gives it as JSON with exactly the parameters that were
   * assigned. Use this for complete metadata in statements: the Nimbus metadata objects cannot tell an assigned value
   * from a default, so they may add parameters that were never set and leave out boolean parameters set to
   * {@code false}.
   *
   * @return a copy of the metadata
   * @throws IllegalStateException if a required parameter is missing, or a parameter has an invalid value
   */
  public @NonNull Map<String, Object> buildMap() {
    this.build();
    return this.toMap();
  }

  /**
   * Gives the metadata as JSON, with parameter names as keys. Nothing is checked, so this works also for metadata
   * that is incomplete, for example metadata that a superior adds in a Subordinate Statement.
   *
   * @return a copy of the metadata
   */
  public @NonNull Map<String, Object> toMap() {
    final Map<String, Object> copy = new LinkedHashMap<>();
    this.parameters.forEach((name, value) -> copy.put(name, value instanceof final List<?> list
        ? new ArrayList<>(list)
        : value));
    return copy;
  }

  /**
   * Sets a parameter. A {@code null} value removes it.
   *
   * @param name the parameter name
   * @param value the value, which must be a JSON value (string, number, boolean, list or map)
   * @return this builder
   */
  public @NonNull B parameter(final @NonNull String name, final @Nullable Object value) {
    Objects.requireNonNull(name, "name must not be null");
    if (value == null) {
      this.parameters.remove(name);
    }
    else {
      this.parameters.put(name, value);
    }
    return this.self();
  }

  /**
   * Sets a parameter for a language. A {@code null} value removes it.
   *
   * @param name the parameter name
   * @param languageTag the language tag (for example {@code sv}), or {@code null} for a value without language
   * @param value the value, which must be a JSON value
   * @return this builder
   */
  public @NonNull B parameter(
      final @NonNull String name, final @Nullable String languageTag, final @Nullable Object value) {
    return this.parameter(languageTag == null ? name : name + "#" + languageTag, value);
  }

  /**
   * Sets {@code organization_name}.
   *
   * @param organizationName the organization name
   * @return this builder
   */
  public @NonNull B organizationName(final @Nullable String organizationName) {
    return this.parameter("organization_name", organizationName);
  }

  /**
   * Sets {@code organization_name} for a language.
   *
   * @param organizationName the organization name
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull B organizationName(final @Nullable String organizationName, final @NonNull String languageTag) {
    return this.parameter("organization_name", languageTag, organizationName);
  }

  /**
   * Sets {@code organization_identifier}, defined by OpenID Federation Organization Identifier Metadata Parameter 1.0
   * (OIDC Sweden), for example {@code urn:glue:iso6523:0007:2021006883}.
   *
   * @param organizationIdentifier the organization identifier
   * @return this builder
   */
  public @NonNull B organizationIdentifier(final @Nullable String organizationIdentifier) {
    return this.parameter(ORGANIZATION_IDENTIFIER, organizationIdentifier);
  }

  /**
   * Sets {@code organization_uri}.
   *
   * @param organizationUri the URI of the organization's web site
   * @return this builder
   */
  public @NonNull B organizationUri(final @Nullable URI organizationUri) {
    return this.parameter("organization_uri", toString(organizationUri));
  }

  /**
   * Sets {@code display_name}.
   *
   * @param displayName the display name
   * @return this builder
   */
  public @NonNull B displayName(final @Nullable String displayName) {
    return this.parameter("display_name", displayName);
  }

  /**
   * Sets {@code display_name} for a language.
   *
   * @param displayName the display name
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull B displayName(final @Nullable String displayName, final @NonNull String languageTag) {
    return this.parameter("display_name", languageTag, displayName);
  }

  /**
   * Sets {@code description}.
   *
   * @param description the description
   * @return this builder
   */
  public @NonNull B description(final @Nullable String description) {
    return this.parameter("description", description);
  }

  /**
   * Sets {@code description} for a language.
   *
   * @param description the description
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull B description(final @Nullable String description, final @NonNull String languageTag) {
    return this.parameter("description", languageTag, description);
  }

  /**
   * Sets {@code keywords}.
   *
   * @param keywords the keywords
   * @return this builder
   */
  public @NonNull B keywords(final @Nullable List<String> keywords) {
    return this.parameter("keywords", copy(keywords));
  }

  /**
   * Sets {@code contacts}.
   *
   * @param contacts the contacts, for example e-mail addresses
   * @return this builder
   */
  public @NonNull B contacts(final @Nullable List<String> contacts) {
    return this.parameter("contacts", copy(contacts));
  }

  /**
   * Sets {@code logo_uri}.
   *
   * @param logoUri the logo URI
   * @return this builder
   */
  public @NonNull B logoUri(final @Nullable URI logoUri) {
    return this.parameter("logo_uri", toString(logoUri));
  }

  /**
   * Sets {@code policy_uri}.
   *
   * @param policyUri the policy URI
   * @return this builder
   */
  public @NonNull B policyUri(final @Nullable URI policyUri) {
    return this.parameter("policy_uri", toString(policyUri));
  }

  /**
   * Sets {@code information_uri}.
   *
   * @param informationUri the information URI
   * @return this builder
   */
  public @NonNull B informationUri(final @Nullable URI informationUri) {
    return this.parameter("information_uri", toString(informationUri));
  }

  /**
   * Sets {@code jwks}. Only the public keys are included.
   *
   * @param jwks the JWK Set
   * @return this builder
   */
  public @NonNull B jwks(final @Nullable JWKSet jwks) {
    return this.parameter("jwks", jwks == null ? null : jwks.toPublicJWKSet().toJSONObject(true));
  }

  /**
   * Sets {@code jwks_uri}.
   *
   * @param jwksUri the JWK Set URI
   * @return this builder
   */
  public @NonNull B jwksUri(final @Nullable URI jwksUri) {
    return this.parameter("jwks_uri", toString(jwksUri));
  }

  /**
   * Sets {@code signed_jwks_uri}.
   *
   * @param signedJwksUri the signed JWK Set URI
   * @return this builder
   */
  public @NonNull B signedJwksUri(final @Nullable URI signedJwksUri) {
    return this.parameter("signed_jwks_uri", toString(signedJwksUri));
  }

  /**
   * Gives a URI as a string.
   *
   * @param uri the URI
   * @return the string, or {@code null}
   */
  protected static @Nullable String toString(final @Nullable URI uri) {
    return uri == null ? null : uri.toString();
  }

  /**
   * Gives an algorithm as its name.
   *
   * @param algorithm the algorithm
   * @return the name, or {@code null}
   */
  protected static @Nullable String toString(final @Nullable Algorithm algorithm) {
    return algorithm == null ? null : algorithm.getName();
  }

  /**
   * Gives an identifier as its value.
   *
   * @param identifier the identifier
   * @return the value, or {@code null}
   */
  protected static @Nullable String toString(final @Nullable Identifier identifier) {
    return identifier == null ? null : identifier.getValue();
  }

  /**
   * Gives a list of values as a list of JSON values.
   *
   * @param values the values
   * @param mapper gives the JSON value of a value
   * @param <V> the type of the values
   * @return the JSON values, or {@code null}
   */
  protected static <V> @Nullable List<Object> toList(
      final @Nullable List<V> values, final @NonNull Function<V, ?> mapper) {
    return values == null ? null : new ArrayList<>(values.stream().map(mapper).toList());
  }

  /**
   * Copies a list.
   *
   * @param values the list, may be {@code null}
   * @return a modifiable copy, or {@code null}
   */
  private static @Nullable List<Object> copy(final @Nullable List<?> values) {
    return values == null ? null : new ArrayList<>(values);
  }

}
