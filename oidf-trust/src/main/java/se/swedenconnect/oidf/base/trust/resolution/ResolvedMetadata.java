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
package se.swedenconnect.oidf.base.trust.resolution;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.as.AuthorizationServerMetadata;
import com.nimbusds.oauth2.sdk.client.ClientMetadata;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.nimbus.metadata.FederationEntityMetadata;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The resolved metadata of the subject of a trust chain, per Entity Type (OpenID Federation 1.0, Section 6.1). It is
 * created by {@link MetadataResolver}.
 *
 * @author Martin Lindström
 */
public final class ResolvedMetadata {

  /** The Nimbus metadata class of each Entity Type. */
  private static final Map<EntityType, Class<?>> METADATA_CLASSES = Map.of(
      EntityType.OPENID_PROVIDER, OIDCProviderMetadata.class,
      EntityType.OPENID_RELYING_PARTY, OIDCClientMetadata.class,
      EntityType.OAUTH_AUTHORIZATION_SERVER, AuthorizationServerMetadata.class,
      EntityType.OAUTH_CLIENT, ClientMetadata.class,
      EntityType.FEDERATION_ENTITY, FederationEntityMetadata.class);

  /** The metadata by Entity Type Identifier. */
  private final Map<String, Map<String, Object>> metadata;

  /**
   * Constructor.
   *
   * @param metadata the metadata by Entity Type Identifier
   */
  ResolvedMetadata(final @NonNull Map<String, Map<String, Object>> metadata) {
    final Map<String, Map<String, Object>> copy = new LinkedHashMap<>();
    Objects.requireNonNull(metadata, "metadata must not be null")
        .forEach((type, parameters) -> copy.put(type, Collections.unmodifiableMap(new LinkedHashMap<>(parameters))));
    this.metadata = Collections.unmodifiableMap(copy);
  }

  /**
   * Creates resolved metadata from metadata by Entity Type Identifier, for example metadata that a store has saved, or
   * metadata that a plugin of the peer registry has changed. Nothing is checked.
   *
   * @param metadata the metadata by Entity Type Identifier
   * @return the resolved metadata
   */
  public static @NonNull ResolvedMetadata of(final @NonNull Map<String, Map<String, Object>> metadata) {
    return new ResolvedMetadata(metadata);
  }

  /**
   * Gets the resolved metadata.
   *
   * @return the metadata by Entity Type Identifier, which may be empty
   */
  public @NonNull Map<String, Map<String, Object>> getMetadata() {
    return this.metadata;
  }

  /**
   * Gets the resolved metadata of one Entity Type.
   *
   * @param entityType the Entity Type
   * @return the metadata, or {@code null} if the subject has no metadata of that type
   */
  public @Nullable Map<String, Object> getMetadata(final @NonNull EntityType entityType) {
    return this.metadata.get(Objects.requireNonNull(entityType, "entityType must not be null").getValue());
  }

  /**
   * Gets the resolved metadata of one Entity Type as the Nimbus metadata class of that type. The class must be the one
   * for the Entity Type:
   * <ul>
   * <li>{@code openid_provider}: {@link OIDCProviderMetadata}</li>
   * <li>{@code openid_relying_party}: {@link OIDCClientMetadata}</li>
   * <li>{@code oauth_authorization_server}: {@link AuthorizationServerMetadata}</li>
   * <li>{@code oauth_client}: {@link ClientMetadata}</li>
   * <li>{@code federation_entity}: {@link FederationEntityMetadata} from {@code nimbus-oidf-addons}</li>
   * </ul>
   * <p>
   * The objects are for reading. The Nimbus metadata classes add default values when they are written as JSON, so
   * {@link #getMetadata(EntityType)} gives the metadata exactly as resolved.
   * </p>
   *
   * @param entityType the Entity Type
   * @param metadataClass the metadata class for the Entity Type
   * @param <T> the metadata class
   * @return the metadata, or {@code null} if the subject has no metadata of that type
   * @throws ParseException if the metadata cannot be parsed into the class, for example because a required parameter
   *     is missing
   * @throws IllegalArgumentException if the class is not the one for the Entity Type
   */
  public <T> @Nullable T getMetadata(final @NonNull EntityType entityType, final @NonNull Class<T> metadataClass)
      throws ParseException {
    Objects.requireNonNull(metadataClass, "metadataClass must not be null");
    final Class<?> expected = METADATA_CLASSES.get(Objects.requireNonNull(entityType, "entityType must not be null"));
    if (expected == null) {
      throw new IllegalArgumentException("There is no metadata class for the Entity Type " + entityType);
    }
    if (!expected.equals(metadataClass)) {
      throw new IllegalArgumentException("The metadata class for %s is %s, not %s"
          .formatted(entityType, expected.getName(), metadataClass.getName()));
    }
    final Map<String, Object> metadata = this.getMetadata(entityType);
    if (metadata == null) {
      return null;
    }
    final JSONObject json = new JSONObject(metadata);
    final Object parsed;
    if (EntityType.OPENID_PROVIDER.equals(entityType)) {
      parsed = OIDCProviderMetadata.parse(json);
    }
    else if (EntityType.OPENID_RELYING_PARTY.equals(entityType)) {
      parsed = OIDCClientMetadata.parse(json);
    }
    else if (EntityType.OAUTH_AUTHORIZATION_SERVER.equals(entityType)) {
      parsed = AuthorizationServerMetadata.parse(json);
    }
    else if (EntityType.OAUTH_CLIENT.equals(entityType)) {
      parsed = ClientMetadata.parse(json);
    }
    else {
      parsed = FederationEntityMetadata.parse(metadata);
    }
    return metadataClass.cast(parsed);
  }

  /**
   * Gets the Entity Types of the resolved metadata.
   *
   * @return the Entity Type Identifiers
   */
  public @NonNull Set<String> getEntityTypes() {
    return this.metadata.keySet();
  }

  /**
   * Gives the metadata, for logging.
   */
  @Override
  public @NonNull String toString() {
    return "ResolvedMetadata" + this.metadata;
  }

}
