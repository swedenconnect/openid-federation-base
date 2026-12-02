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
package se.swedenconnect.oidf.base.trust.peer;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.keys.EntityJwks;
import se.swedenconnect.oidf.base.keys.JwksRepresentation;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Helpers for the keys of the Entity Type of a peer, shared by the sources.
 *
 * @author Martin Lindström
 */
final class PeerKeys {

  /** Hidden constructor. */
  private PeerKeys() {
  }

  /**
   * Gives the metadata with the keys of an Entity Type resolved: its {@code jwks} is set to the keys, and its
   * {@code jwks_uri} and {@code signed_jwks_uri} are removed.
   *
   * @param metadata the metadata
   * @param entityType the Entity Type
   * @param keys the keys
   * @return the metadata with the keys
   */
  static @NonNull ResolvedMetadata withKeys(final @NonNull ResolvedMetadata metadata,
      final @NonNull EntityType entityType, final @NonNull EntityJwks keys) {
    final Map<String, Map<String, Object>> all = new LinkedHashMap<>(metadata.getMetadata());
    final Map<String, Object> parameters =
        new LinkedHashMap<>(Objects.requireNonNull(all.get(entityType.getValue()), "No metadata of the Entity Type"));
    parameters.remove(JwksRepresentation.JWKS_URI.getParameterName());
    parameters.remove(JwksRepresentation.SIGNED_JWKS_URI.getParameterName());
    parameters.put(JwksRepresentation.JWKS.getParameterName(), keys.getKeys().toJSONObject(true));
    all.put(entityType.getValue(), parameters);
    return ResolvedMetadata.of(all);
  }

  /**
   * Gives metadata of an Entity Type without its {@code signed_jwks_uri}.
   *
   * @param metadata the metadata of the Entity Type
   * @return the metadata without the parameter
   */
  static @NonNull Map<String, Object> withoutSignedJwksUri(final @NonNull Map<String, Object> metadata) {
    final Map<String, Object> copy = new LinkedHashMap<>(metadata);
    copy.remove(JwksRepresentation.SIGNED_JWKS_URI.getParameterName());
    return copy;
  }

  /**
   * Tells whether keys that were fetched from a URL may be kept when they cannot be fetched again: whether the
   * metadata still publishes the keys at the same URL in the same way.
   *
   * @param keys the keys obtained before, or {@code null}
   * @param metadata the metadata of the Entity Type now
   * @return whether the keys may be kept
   */
  static boolean sameUrl(final @Nullable EntityJwks keys, final @NonNull Map<String, Object> metadata) {
    if (keys == null || keys.getUri() == null) {
      return false;
    }
    final Object value = metadata.get(keys.getRepresentation().getParameterName());
    return value != null && keys.getUri().toString().equals(String.valueOf(value));
  }

}
