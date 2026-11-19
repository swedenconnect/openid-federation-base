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
package se.swedenconnect.oidf.base;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Objects;

/**
 * Checks entity identifiers against OpenID Federation 1.0, Section 1.2. This is the one place where the check is made,
 * and it is used wherever an entity identifier enters the libraries.
 * <p>
 * An entity identifier must:
 * </p>
 * <ul>
 * <li>use the {@code https} scheme, or {@code http} if that has been explicitly allowed (for local test setups),</li>
 * <li>have a host,</li>
 * <li>have no query, no fragment and no user information.</li>
 * </ul>
 * <p>
 * Port and path are allowed. The Nimbus {@link EntityID} accepts both {@code https} and {@code http} and requires an
 * authority, but does not reject a query or a fragment.
 * </p>
 *
 * @author Martin Lindström
 */
public final class EntityIdentifierUtils {

  // Hidden
  private EntityIdentifierUtils() {
  }

  /**
   * Parses and checks an entity identifier.
   *
   * @param value the entity identifier
   * @param httpAllowed whether the {@code http} scheme is allowed
   * @return the entity identifier
   * @throws InvalidEntityIdentifierException if the value is not a valid entity identifier
   */
  public static @NonNull EntityID parse(final @Nullable String value, final boolean httpAllowed)
      throws InvalidEntityIdentifierException {
    if (value == null) {
      throw new InvalidEntityIdentifierException("Missing entity identifier");
    }
    final EntityID entityId;
    try {
      entityId = new EntityID(value);
    }
    catch (final IllegalArgumentException e) {
      throw new InvalidEntityIdentifierException("Invalid entity identifier '%s': %s".formatted(value, e.getMessage()),
          e);
    }
    validate(entityId, httpAllowed);
    return entityId;
  }

  /**
   * Checks an entity identifier.
   *
   * @param entityId the entity identifier
   * @param httpAllowed whether the {@code http} scheme is allowed
   * @throws InvalidEntityIdentifierException if the entity identifier is not valid
   */
  public static void validate(final @NonNull EntityID entityId, final boolean httpAllowed)
      throws InvalidEntityIdentifierException {
    Objects.requireNonNull(entityId, "entityId must not be null");
    final String value = entityId.getValue();
    final URI uri;
    try {
      uri = new URI(value);
    }
    catch (final URISyntaxException e) {
      throw new InvalidEntityIdentifierException("Invalid entity identifier '%s': %s".formatted(value, e.getMessage()),
          e);
    }
    if (!"https".equalsIgnoreCase(uri.getScheme()) && !(httpAllowed && "http".equalsIgnoreCase(uri.getScheme()))) {
      throw new InvalidEntityIdentifierException(httpAllowed
          ? "Entity identifier '%s' must use the https or http scheme".formatted(value)
          : "Entity identifier '%s' must use the https scheme".formatted(value));
    }
    if (uri.getHost() == null || uri.getHost().isEmpty()) {
      throw new InvalidEntityIdentifierException("Entity identifier '%s' has no host".formatted(value));
    }
    if (uri.getRawUserInfo() != null) {
      throw new InvalidEntityIdentifierException("Entity identifier '%s' must not have user information"
          .formatted(value));
    }
    if (uri.getRawQuery() != null) {
      throw new InvalidEntityIdentifierException("Entity identifier '%s' must not have a query".formatted(value));
    }
    if (uri.getRawFragment() != null) {
      throw new InvalidEntityIdentifierException("Entity identifier '%s' must not have a fragment".formatted(value));
    }
  }

}
