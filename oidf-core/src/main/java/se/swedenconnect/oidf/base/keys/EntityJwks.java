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
package se.swedenconnect.oidf.base.keys;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.text.ParseException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The keys of an Entity Type of an entity, as obtained by a {@link JwksResolver}: the public keys, the way they were
 * published, the URL they were fetched from, and when they were obtained. It can be written to JSON and read back, so
 * that it can be stored with other data about the entity, for example in a peer registry.
 *
 * @author Martin Lindström
 */
public final class EntityJwks {

  /** The JSON member for the keys. */
  private static final String KEYS = "keys";

  /** The JSON member for the representation. */
  private static final String REPRESENTATION = "representation";

  /** The JSON member for the URL. */
  private static final String URI_MEMBER = "uri";

  /** The JSON member for the time the keys were obtained. */
  private static final String OBTAINED = "obtained";

  /** The keys. */
  private final JWKSet keys;

  /** How the keys were published. */
  private final JwksRepresentation representation;

  /** The URL the keys were fetched from, or {@code null} for keys given in the metadata. */
  private final @Nullable URI uri;

  /** When the keys were obtained. */
  private final Instant obtained;

  /**
   * Constructor.
   *
   * @param keys the keys; only their public parts are kept
   * @param representation how the keys were published
   * @param uri the URL the keys were fetched from, or {@code null} for {@link JwksRepresentation#JWKS}
   * @param obtained when the keys were obtained
   * @throws IllegalArgumentException if a URL is given for {@link JwksRepresentation#JWKS}, or missing for another
   *     representation
   */
  public EntityJwks(final @NonNull JWKSet keys, final @NonNull JwksRepresentation representation,
      final @Nullable URI uri, final @NonNull Instant obtained) {
    this.keys = Objects.requireNonNull(keys, "keys must not be null").toPublicJWKSet();
    this.representation = Objects.requireNonNull(representation, "representation must not be null");
    if ((representation == JwksRepresentation.JWKS) != (uri == null)) {
      throw new IllegalArgumentException("A URL must be given for %s, and only for it"
          .formatted(representation == JwksRepresentation.JWKS ? "jwks_uri and signed_jwks_uri" : representation));
    }
    this.uri = uri;
    this.obtained = Objects.requireNonNull(obtained, "obtained must not be null");
  }

  /**
   * Reads keys written by {@link #toJson()}.
   *
   * @param json the JSON
   * @return the keys
   * @throws ParseException if the JSON is not valid
   */
  public static @NonNull EntityJwks parse(final @NonNull String json) throws ParseException {
    final Map<String, Object> object = JSONObjectUtils.parse(Objects.requireNonNull(json, "json must not be null"));
    final Map<String, Object> keys = JSONObjectUtils.getJSONObject(object, KEYS);
    final String representation = JSONObjectUtils.getString(object, REPRESENTATION);
    if (keys == null || representation == null || !object.containsKey(OBTAINED)) {
      throw new ParseException("Missing %s, %s or %s".formatted(KEYS, REPRESENTATION, OBTAINED), 0);
    }
    try {
      return new EntityJwks(JWKSet.parse(keys), JwksRepresentation.valueOf(representation),
          JSONObjectUtils.getURI(object, URI_MEMBER),
          Instant.ofEpochSecond(JSONObjectUtils.getLong(object, OBTAINED)));
    }
    catch (final IllegalArgumentException e) {
      throw new ParseException("Invalid keys: " + e.getMessage(), 0);
    }
  }

  /**
   * Writes the keys as JSON, read back with {@link #parse(String)}.
   *
   * @return the JSON
   */
  public @NonNull String toJson() {
    final Map<String, Object> object = new LinkedHashMap<>();
    object.put(KEYS, this.keys.toJSONObject(true));
    object.put(REPRESENTATION, this.representation.name());
    if (this.uri != null) {
      object.put(URI_MEMBER, this.uri.toString());
    }
    object.put(OBTAINED, this.obtained.getEpochSecond());
    return JSONObjectUtils.toJSONString(object);
  }

  /**
   * Gets the keys.
   *
   * @return the public keys
   */
  public @NonNull JWKSet getKeys() {
    return this.keys;
  }

  /**
   * Gets how the keys were published.
   *
   * @return the representation
   */
  public @NonNull JwksRepresentation getRepresentation() {
    return this.representation;
  }

  /**
   * Gets the URL the keys were fetched from.
   *
   * @return the URL, or {@code null} for keys given in the metadata
   */
  public @Nullable URI getUri() {
    return this.uri;
  }

  /**
   * Gets when the keys were obtained.
   *
   * @return the time
   */
  public @NonNull Instant getObtained() {
    return this.obtained;
  }

  /**
   * Tells whether the keys hold a key with the given key identifier.
   *
   * @param kid the key identifier
   * @return whether there is such a key
   */
  public boolean hasKey(final @NonNull String kid) {
    return this.keys.getKeyByKeyId(Objects.requireNonNull(kid, "kid must not be null")) != null;
  }

}
