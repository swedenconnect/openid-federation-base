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
package se.swedenconnect.oidf.base.spring.autoconfigure.trust;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.core.io.Resource;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.trust.TrustedEntity;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Creates the objects of the trust settings from their properties, with messages that name the property.
 *
 * @author Martin Lindström
 */
public final class TrustedEntities {

  // Hidden
  private TrustedEntities() {
  }

  /**
   * Creates a trusted entity from properties that have been checked with
   * {@link TrustedEntityProperties#validate(String)}.
   *
   * @param properties the properties
   * @param property the property that holds the trusted entity, for the messages
   * @return the trusted entity
   * @throws IllegalStateException if the properties cannot be used
   */
  public static @NonNull TrustedEntity create(final @NonNull TrustedEntityProperties properties,
      final @NonNull String property) {
    Objects.requireNonNull(properties, "properties must not be null");
    final EntityID entityId = entityId(properties.getEntityId(), property + ".entity-id");
    try {
      final TrustedEntity.Builder builder = TrustedEntity.builder(entityId);
      if (properties.getJwks() != null) {
        builder.jwkSet(parseJwkSet(properties.getJwks(), property + ".jwks"));
      }
      if (properties.getJwksResource() != null) {
        builder.jwkSet(parseJwkSet(read(properties.getJwksResource(), property + ".jwks-resource"),
            property + ".jwks-resource"));
      }
      for (final TrustedEntityProperties.KeyProperties key : properties.getKeys()) {
        final String kid = Objects.requireNonNull(key.getKid());
        if (key.getCertificate() != null) {
          builder.certificate(kid, key.getCertificate());
        }
        else {
          builder.publicKey(kid, Objects.requireNonNull(key.getPublicKey()));
        }
      }
      return builder.build();
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("%s: %s".formatted(property, e.getMessage()), e);
    }
  }

  /**
   * Parses and checks an entity identifier.
   *
   * @param value the value
   * @param property the property, for the message
   * @return the entity identifier
   * @throws IllegalStateException if the value is not a valid entity identifier
   */
  public static @NonNull EntityID entityId(final @Nullable String value, final @NonNull String property) {
    try {
      return EntityIdentifierUtils.parse(value);
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new IllegalStateException("%s: %s".formatted(property, e.getMessage()), e);
    }
  }

  /**
   * Parses and checks entity identifiers.
   *
   * @param values the values
   * @param property the property that holds them, for the messages
   * @return the entity identifiers
   * @throws IllegalStateException if a value is not a valid entity identifier
   */
  public static @NonNull List<EntityID> entityIds(final @NonNull List<String> values,
      final @NonNull String property) throws IllegalStateException {
    final List<EntityID> entityIds = new ArrayList<>();
    for (int i = 0; i < values.size(); i++) {
      entityIds.add(entityId(values.get(i), "%s[%d]".formatted(property, i)));
    }
    return entityIds;
  }

  /**
   * Parses a JWK Set.
   *
   * @param json the JWK Set in JSON
   * @param property the property, for the message
   * @return the JWK Set
   * @throws IllegalStateException if the value is not a JWK Set
   */
  private static @NonNull JWKSet parseJwkSet(final @NonNull String json, final @NonNull String property) {
    try {
      return JWKSet.parse(json);
    }
    catch (final ParseException e) {
      throw new IllegalStateException("%s: not a JWK Set: %s".formatted(property, e.getMessage()), e);
    }
  }

  /**
   * Reads a resource as text.
   *
   * @param resource the resource
   * @param property the property, for the message
   * @return the text
   * @throws IllegalStateException if the resource cannot be read
   */
  public static @NonNull String read(final @NonNull Resource resource, final @NonNull String property) {
    try (final InputStream in = resource.getInputStream()) {
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
    catch (final IOException e) {
      throw new IllegalStateException("%s: %s cannot be read: %s".formatted(property, resource, e.getMessage()), e);
    }
  }

}
