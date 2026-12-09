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

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.client.CacheMode;
import se.swedenconnect.oidf.base.client.JwksFetcher;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;

import java.net.URI;
import java.net.URISyntaxException;
import java.text.ParseException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Gets the keys of an Entity Type of an entity from the metadata of that Entity Type, whichever way they are
 * published (OpenID Federation 1.0, Section 5.2.1).
 * <p>
 * A {@code signed_jwks_uri} is used first. Its signed JWK Set is verified with the entity's Federation Entity Keys. If
 * it cannot be fetched or is not valid, the {@code jwks} in the metadata is used, if there is one; this is logged.
 * There is never a fallback from {@code signed_jwks_uri} to {@code jwks_uri}: the signed JWK Set protects against
 * someone who can change what is sent over TLS, and such a fallback would let that someone choose the keys. The
 * {@code jwks} is used when there is no {@code signed_jwks_uri}, and the {@code jwks_uri} only when the metadata has
 * neither. The keys must follow the {@code use} rule ({@link FederationJwtVerifier#checkKeyUse(JWKSet)}).
 * </p>
 * <p>
 * When a token arrives with a {@code kid} that is not among the keys, {@link #refresh(EntityJwks, EntityID, Map,
 * JWKSet)} gets the keys again from their source, but not sooner than a minimum time after they were last obtained, so
 * that tokens with made-up key identifiers cannot make the application fetch the keys again and again.
 * </p>
 *
 * @author Martin Lindström
 */
public class JwksResolver {

  /** The default minimum time between two fetches of the keys of an entity after unknown key identifiers: 5 minutes. */
  public static final Duration DEFAULT_MIN_REFRESH_INTERVAL = Duration.ofMinutes(5);

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(JwksResolver.class);

  /** Fetches the JWK Sets. */
  private final JwksFetcher fetcher;

  /** The minimum time between two fetches after unknown key identifiers. */
  private final Duration minRefreshInterval;

  /** Verifies signed JWK Sets. */
  private final FederationJwtVerifier verifier;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param fetcher fetches the JWK Sets, for example a federation client
   * @param minRefreshInterval the minimum time between two fetches of the keys of an entity after unknown key
   *     identifiers, or {@code null} for {@link #DEFAULT_MIN_REFRESH_INTERVAL}
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if the minimum time is negative
   */
  public JwksResolver(final @NonNull JwksFetcher fetcher, final @Nullable Duration minRefreshInterval,
      final @Nullable ClockSettings clockSettings) {
    this.fetcher = Objects.requireNonNull(fetcher, "fetcher must not be null");
    this.minRefreshInterval = minRefreshInterval != null ? minRefreshInterval : DEFAULT_MIN_REFRESH_INTERVAL;
    if (this.minRefreshInterval.isNegative()) {
      throw new IllegalArgumentException("minRefreshInterval must not be negative");
    }
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    this.verifier = new FederationJwtVerifier(this.clockSettings);
  }

  /**
   * Gets the keys of an Entity Type of an entity.
   *
   * @param entityId the entity
   * @param metadata the metadata of the Entity Type, as resolved, with metadata policy applied
   * @param entityKeys the Federation Entity Keys of the entity, from its Entity Configuration, which the caller has
   *     validated through a trust chain
   * @return the keys
   * @throws FederationException if the keys cannot be obtained, are not valid, or the metadata publishes none
   */
  public @NonNull EntityJwks resolve(final @NonNull EntityID entityId, final @NonNull Map<String, Object> metadata,
      final @NonNull JWKSet entityKeys) throws FederationException {
    return this.resolve(entityId, metadata, entityKeys, null);
  }

  /**
   * Tells whether the metadata of an Entity Type publishes keys: whether it has a {@code jwks}, {@code jwks_uri} or
   * {@code signed_jwks_uri}.
   *
   * @param metadata the metadata of the Entity Type
   * @return whether it publishes keys
   */
  public static boolean publishesKeys(final @NonNull Map<String, Object> metadata) {
    Objects.requireNonNull(metadata, "metadata must not be null");
    for (final JwksRepresentation representation : JwksRepresentation.values()) {
      if (metadata.get(representation.getParameterName()) != null) {
        return true;
      }
    }
    return false;
  }

  /**
   * Gets the keys of an Entity Type of an entity again from their source, after a token arrived with a key identifier
   * that is not among the current keys. If the current keys were obtained less than the minimum time ago, or the keys
   * cannot be obtained, the current keys are given.
   *
   * @param current the current keys
   * @param entityId the entity
   * @param metadata the metadata of the Entity Type, as resolved, with metadata policy applied
   * @param entityKeys the Federation Entity Keys of the entity, from its validated Entity Configuration
   * @return the new keys, or the current keys
   */
  public @NonNull EntityJwks refresh(final @NonNull EntityJwks current, final @NonNull EntityID entityId,
      final @NonNull Map<String, Object> metadata, final @NonNull JWKSet entityKeys) {
    Objects.requireNonNull(current, "current must not be null");
    if (this.clockSettings.now().isBefore(current.getObtained().plus(this.minRefreshInterval))) {
      log.debug("The keys of {} were obtained at {}, and are not fetched again yet", entityId, current.getObtained());
      return current;
    }
    try {
      return this.resolve(entityId, metadata, entityKeys, CacheMode.REFRESH);
    }
    catch (final FederationException e) {
      log.warn("The keys of {} could not be obtained again, the current keys are kept: {}", entityId, e.getMessage());
      return current;
    }
  }

  /**
   * Gets the keys of an Entity Type of an entity.
   *
   * @param entityId the entity
   * @param metadata the metadata of the Entity Type
   * @param entityKeys the Federation Entity Keys of the entity
   * @param cacheMode the cache mode of the fetches, or {@code null} for the default of the fetcher
   * @return the keys
   * @throws FederationException if the keys cannot be obtained
   */
  private @NonNull EntityJwks resolve(final @NonNull EntityID entityId, final @NonNull Map<String, Object> metadata,
      final @NonNull JWKSet entityKeys, final @Nullable CacheMode cacheMode) throws FederationException {
    Objects.requireNonNull(entityId, "entityId must not be null");
    Objects.requireNonNull(metadata, "metadata must not be null");
    Objects.requireNonNull(entityKeys, "entityKeys must not be null");
    final URI signedJwksUri = uri(metadata, JwksRepresentation.SIGNED_JWKS_URI);
    final JWKSet jwks = inlineJwks(metadata);
    if (signedJwksUri != null) {
      try {
        final SignedJwksJwt signedJwks = this.fetcher.signedJwks(signedJwksUri, cacheMode);
        this.verifier.verifySignedJwks(signedJwks, entityId, entityKeys);
        return this.result(entityId, signedJwks.getKeys(), JwksRepresentation.SIGNED_JWKS_URI, signedJwksUri);
      }
      catch (final FederationException e) {
        if (jwks == null) {
          throw e;
        }
        log.warn("The signed JWK Set of {} at {} cannot be used, the jwks in its metadata is used: {}", entityId,
            signedJwksUri, e.getMessage());
      }
    }
    if (jwks != null) {
      return this.result(entityId, jwks, JwksRepresentation.JWKS, null);
    }
    final URI jwksUri = uri(metadata, JwksRepresentation.JWKS_URI);
    if (jwksUri != null) {
      return this.result(entityId, this.fetcher.jwks(jwksUri, cacheMode), JwksRepresentation.JWKS_URI, jwksUri);
    }
    throw new FederationValidationException(ErrorCodes.INVALID_JWKS,
        "The metadata of %s publishes no keys".formatted(entityId));
  }

  /**
   * Checks the keys and makes the result.
   *
   * @param entityId the entity
   * @param keys the keys
   * @param representation how they were published
   * @param uri the URL they were fetched from, or {@code null}
   * @return the result
   * @throws FederationValidationException if the keys break the {@code use} rule
   */
  private @NonNull EntityJwks result(final @NonNull EntityID entityId, final @NonNull JWKSet keys,
      final @NonNull JwksRepresentation representation, final @Nullable URI uri) throws FederationValidationException {
    FederationJwtVerifier.checkKeyUse(keys);
    if (log.isDebugEnabled()) {
      log.debug("Using the keys {} of {} from its {}{}", keys.getKeys().stream().map(JWK::getKeyID).toList(),
          entityId, representation.getParameterName(), uri != null ? " at " + uri : "");
    }
    return new EntityJwks(keys, representation, uri, this.clockSettings.now());
  }

  /**
   * Gets the {@code jwks} of the metadata.
   *
   * @param metadata the metadata
   * @return the keys, or {@code null} if there is no {@code jwks}
   * @throws FederationValidationException if the {@code jwks} is not a JWK Set of public keys
   */
  private static @Nullable JWKSet inlineJwks(final @NonNull Map<String, Object> metadata)
      throws FederationValidationException {
    final Object value = metadata.get(JwksRepresentation.JWKS.getParameterName());
    if (value == null) {
      return null;
    }
    if (!(value instanceof final Map<?, ?> map)) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWKS, "The jwks in the metadata is not a JSON object");
    }
    final JWKSet jwks;
    final Map<String, Object> object = new LinkedHashMap<>();
    map.forEach((name, member) -> object.put(String.valueOf(name), member));
    try {
      jwks = JWKSet.parse(object);
    }
    catch (final ParseException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWKS,
          "The jwks in the metadata is not a JWK Set: " + e.getMessage(), e);
    }
    for (final JWK key : jwks.getKeys()) {
      if (key.isPrivate()) {
        throw new FederationValidationException(ErrorCodes.INVALID_JWKS,
            "The jwks in the metadata holds a private key");
      }
    }
    return jwks;
  }

  /**
   * Gets a URL of the metadata, which must use {@code https}.
   *
   * @param metadata the metadata
   * @param representation the representation whose parameter holds the URL
   * @return the URL, or {@code null} if the parameter is absent
   * @throws FederationValidationException if the value is not an {@code https} URL
   */
  private static @Nullable URI uri(final @NonNull Map<String, Object> metadata,
      final @NonNull JwksRepresentation representation) throws FederationValidationException {
    final Object value = metadata.get(representation.getParameterName());
    if (value == null) {
      return null;
    }
    try {
      final URI uri = new URI(String.valueOf(value));
      if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
        throw new URISyntaxException(String.valueOf(value), "not an https URL with a host");
      }
      return uri;
    }
    catch (final URISyntaxException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWKS, "The %s in the metadata is not valid: %s"
          .formatted(representation.getParameterName(), e.getMessage()), e);
    }
  }

}
