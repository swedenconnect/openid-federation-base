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
package se.swedenconnect.oidf.base.nimbus.federation;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads and checks claim values. Used by the claims sets of this package to validate their claims when parsed, so
 * that their getters do not fail afterwards.
 *
 * @author Martin Lindström
 */
final class ClaimsValidation {

  // Hidden
  private ClaimsValidation() {
  }

  /**
   * Gets a required string claim.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the value
   * @throws ParseException if the claim is missing or is not a string
   */
  static @NonNull String requiredString(final @NonNull Map<String, Object> claims, final @NonNull String name)
      throws ParseException {
    final String value = optionalString(claims, name);
    if (value == null) {
      throw new ParseException("Missing %s claim".formatted(name));
    }
    return value;
  }

  /**
   * Gets an optional string claim.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the value, or {@code null}
   * @throws ParseException if the claim is not a string
   */
  static @Nullable String optionalString(final @NonNull Map<String, Object> claims, final @NonNull String name)
      throws ParseException {
    final Object value = claims.get(name);
    if (value == null) {
      return null;
    }
    if (!(value instanceof final String string)) {
      throw new ParseException("The %s claim must be a string".formatted(name));
    }
    return string;
  }

  /**
   * Gets a required entity identifier claim.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the entity identifier
   * @throws ParseException if the claim is missing or is not an entity identifier
   */
  static @NonNull EntityID requiredEntityId(final @NonNull Map<String, Object> claims, final @NonNull String name)
      throws ParseException {
    return toEntityId(requiredString(claims, name), name);
  }

  /**
   * Gets an optional entity identifier claim.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the entity identifier, or {@code null}
   * @throws ParseException if the claim is not valid
   */
  static @Nullable EntityID optionalEntityId(final @NonNull Map<String, Object> claims, final @NonNull String name)
      throws ParseException {
    final String value = optionalString(claims, name);
    return value == null ? null : toEntityId(value, name);
  }

  /**
   * Gets an optional claim holding an array of entity identifiers.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the entity identifiers, or {@code null}
   * @throws ParseException if the claim is not valid
   */
  static @Nullable List<EntityID> optionalEntityIds(
      final @NonNull Map<String, Object> claims, final @NonNull String name) throws ParseException {
    final List<String> values = optionalStrings(claims, name);
    if (values == null) {
      return null;
    }
    final List<EntityID> result = new ArrayList<>();
    for (final String value : values) {
      result.add(toEntityId(value, name));
    }
    return Collections.unmodifiableList(result);
  }

  /**
   * Turns a value into an entity identifier.
   *
   * @param value the value, may be {@code null}
   * @param name the claim name, for the error message
   * @return the entity identifier
   * @throws ParseException if the value is not an entity identifier
   */
  static @NonNull EntityID toEntityId(final @Nullable Object value, final @NonNull String name)
      throws ParseException {
    if (!(value instanceof final String string)) {
      throw new ParseException("%s must be an entity identifier".formatted(name));
    }
    try {
      return new EntityID(string);
    }
    catch (final IllegalArgumentException e) {
      throw new ParseException("%s is not a valid entity identifier: %s".formatted(name, e.getMessage()), e);
    }
  }

  /**
   * Gets an optional claim holding an array of strings.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the strings, or {@code null}
   * @throws ParseException if the claim is not valid
   */
  static @Nullable List<String> optionalStrings(final @NonNull Map<String, Object> claims, final @NonNull String name)
      throws ParseException {
    return toStrings(claims.get(name), name);
  }

  /**
   * Turns a value into a list of strings.
   *
   * @param value the value, may be {@code null}
   * @param name the claim name, for the error message
   * @return the strings, or {@code null} if the value is {@code null}
   * @throws ParseException if the value is not an array of strings
   */
  static @Nullable List<String> toStrings(final @Nullable Object value, final @NonNull String name)
      throws ParseException {
    if (value == null) {
      return null;
    }
    if (!(value instanceof final Collection<?> list) || !list.stream().allMatch(String.class::isInstance)) {
      throw new ParseException("%s must be an array of strings".formatted(name));
    }
    return list.stream().map(String.class::cast).toList();
  }

  /**
   * Turns a value into a list of URIs.
   *
   * @param value the value, may be {@code null}
   * @param name the claim name, for the error message
   * @return the URIs, or {@code null} if the value is {@code null}
   * @throws ParseException if the value is not an array of strings that are URIs
   */
  static @Nullable List<URI> toUris(final @Nullable Object value, final @NonNull String name)
      throws ParseException {
    final List<String> strings = toStrings(value, name);
    if (strings == null) {
      return null;
    }
    final List<URI> uris = new ArrayList<>();
    for (final String string : strings) {
      try {
        uris.add(new URI(string));
      }
      catch (final URISyntaxException e) {
        throw new ParseException("%s must be an array of URIs".formatted(name), e);
      }
    }
    return List.copyOf(uris);
  }

  /**
   * Gets a required time claim, in seconds since the epoch.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the time
   * @throws ParseException if the claim is missing or is not a number
   */
  static @NonNull Date requiredTime(final @NonNull Map<String, Object> claims, final @NonNull String name)
      throws ParseException {
    final Date value = optionalTime(claims, name);
    if (value == null) {
      throw new ParseException("Missing %s claim".formatted(name));
    }
    return value;
  }

  /**
   * Gets an optional time claim, in seconds since the epoch.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the time, or {@code null}
   * @throws ParseException if the claim is not a number
   */
  static @Nullable Date optionalTime(final @NonNull Map<String, Object> claims, final @NonNull String name)
      throws ParseException {
    final Object value = claims.get(name);
    if (value == null) {
      return null;
    }
    if (!(value instanceof final Number number)) {
      throw new ParseException("The %s claim must be a number".formatted(name));
    }
    return new Date(number.longValue() * 1000L);
  }

  /**
   * Gets an optional URI claim.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the URI, or {@code null}
   * @throws ParseException if the claim is not a URI
   */
  static @Nullable URI optionalUri(final @NonNull Map<String, Object> claims, final @NonNull String name)
      throws ParseException {
    final String value = optionalString(claims, name);
    if (value == null) {
      return null;
    }
    try {
      return new URI(value);
    }
    catch (final URISyntaxException e) {
      throw new ParseException("The %s claim must be a URI".formatted(name), e);
    }
  }

  /**
   * Gets an optional JSON object claim.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the JSON object, unmodifiable, or {@code null}
   * @throws ParseException if the claim is not a JSON object
   */
  static @Nullable Map<String, Object> optionalObject(
      final @NonNull Map<String, Object> claims, final @NonNull String name) throws ParseException {
    final Object value = claims.get(name);
    return value == null ? null : toObject(value, name);
  }

  /**
   * Turns a value into a JSON object.
   *
   * @param value the value, may be {@code null}
   * @param name the claim name, for the error message
   * @return the JSON object, unmodifiable
   * @throws ParseException if the value is not a JSON object
   */
  @SuppressWarnings("unchecked")
  static @NonNull Map<String, Object> toObject(final @Nullable Object value, final @NonNull String name)
      throws ParseException {
    if (!(value instanceof final Map<?, ?> map)) {
      throw new ParseException("%s must be a JSON object".formatted(name));
    }
    return Collections.unmodifiableMap((Map<String, Object>) map);
  }

  /**
   * Gets an optional JSON object claim whose members are JSON objects, such as {@code metadata}.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the JSON object, unmodifiable, or {@code null}
   * @throws ParseException if the claim or one of its members is not a JSON object
   */
  static @Nullable Map<String, Map<String, Object>> optionalObjectOfObjects(
      final @NonNull Map<String, Object> claims, final @NonNull String name) throws ParseException {
    final Map<String, Object> value = optionalObject(claims, name);
    if (value == null) {
      return null;
    }
    final Map<String, Map<String, Object>> result = new LinkedHashMap<>();
    for (final Map.Entry<String, Object> entry : value.entrySet()) {
      result.put(entry.getKey(), toObject(entry.getValue(), "%s.%s".formatted(name, entry.getKey())));
    }
    return Collections.unmodifiableMap(result);
  }

  /**
   * Gets an optional JWK Set claim.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the JWK Set, or {@code null}
   * @throws ParseException if the claim is not a JWK Set where every key has a unique {@code kid}
   */
  static @Nullable JWKSet optionalJwkSet(final @NonNull Map<String, Object> claims, final @NonNull String name)
      throws ParseException {
    final Object value = claims.get(name);
    return value == null ? null : toJwkSet(value, name);
  }

  /**
   * Turns a value into a JWK Set.
   *
   * @param value the value, may be {@code null}
   * @param name the claim name, for the error message
   * @return the JWK Set
   * @throws ParseException if the value is not a JWK Set where every key has a unique {@code kid}
   */
  static @NonNull JWKSet toJwkSet(final @Nullable Object value, final @NonNull String name) throws ParseException {
    final JWKSet jwkSet;
    try {
      jwkSet = JWKSet.parse(toObject(value, name));
    }
    catch (final java.text.ParseException e) {
      throw new ParseException("%s is not a valid JWK Set: %s".formatted(name, e.getMessage()), e);
    }
    final Set<String> kids = new HashSet<>();
    for (final JWK key : jwkSet.getKeys()) {
      if (key.getKeyID() == null || !kids.add(key.getKeyID())) {
        throw new ParseException("Every key in %s must have a unique kid".formatted(name));
      }
    }
    return jwkSet;
  }

  /**
   * Gets an optional {@code trust_marks} claim.
   *
   * @param claims the claims
   * @param name the claim name
   * @return the trust mark entries, or {@code null}
   * @throws ParseException if the claim is not an array of valid trust mark entries
   */
  static @Nullable List<TrustMarkEntry> optionalTrustMarkEntries(
      final @NonNull Map<String, Object> claims, final @NonNull String name) throws ParseException {
    final Object value = claims.get(name);
    if (value == null) {
      return null;
    }
    if (!(value instanceof final Collection<?> entries)) {
      throw new ParseException("The %s claim must be an array".formatted(name));
    }
    final List<TrustMarkEntry> result = new ArrayList<>();
    for (final Object entry : entries) {
      result.add(TrustMarkEntry.parse(toObject(entry, "A %s element".formatted(name))));
    }
    return Collections.unmodifiableList(result);
  }

  /**
   * Checks that none of the given claims are present.
   *
   * @param claims the claims
   * @param names the names of the claims that must not be present
   * @param kind the kind of statement, for the error message
   * @throws ParseException if one of the claims is present
   */
  static void rejectClaims(final @NonNull Map<String, Object> claims, final @NonNull Collection<String> names,
      final @NonNull String kind) throws ParseException {
    for (final String name : names) {
      if (claims.get(name) != null) {
        throw new ParseException("The %s claim must not be present in a %s".formatted(name, kind));
      }
    }
  }

  /**
   * Creates the exception for a claim that was validated when parsed, but is not valid when read.
   *
   * @param e the parse error
   * @return the exception
   */
  static @NonNull IllegalStateException invalidClaim(final @NonNull ParseException e) {
    return new IllegalStateException("Invalid claim: " + e.getMessage(), e);
  }

}
