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
package se.swedenconnect.oidf.base.client.auth;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Client authentication with {@code private_key_jwt} (OpenID Federation 1.0, Section 8.8, and OpenID Connect Core 1.0,
 * Section 9). The client assertion is a JWT with our entity identifier as {@code iss} and {@code sub}, the entity whose
 * endpoint is called as {@code aud}, a random {@code jti}, and {@code iat} and {@code exp}. It is signed with our
 * Federation Entity Keys, with a key that supports one of the algorithms the entity lists, if there is one, and
 * otherwise as our Entity Configuration is signed.
 * <p>
 * As a {@link ClientAuthenticationCallback}, it authenticates to every endpoint that accepts {@code private_key_jwt},
 * and declines the others. An application with other needs uses {@link #create(ClientAuthenticationRequest)} in a
 * callback of its own.
 * </p>
 *
 * @author Martin Lindström
 */
public class PrivateKeyJwtAuthentication implements ClientAuthenticationCallback {

  /** The name of the method. */
  public static final String METHOD = "private_key_jwt";

  /** The value of {@code client_assertion_type}. */
  public static final String ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

  /** The default lifetime of a client assertion: 60 seconds. */
  public static final Duration DEFAULT_LIFETIME = Duration.ofSeconds(60);

  /** The name of the parameter that holds the assertion type. */
  private static final String CLIENT_ASSERTION_TYPE = "client_assertion_type";

  /** The name of the parameter that holds the assertion. */
  private static final String CLIENT_ASSERTION = "client_assertion";

  /** Our entity identifier. */
  private final EntityID entityId;

  /** Our Federation Entity Keys. */
  private final FederationEntityKeys keys;

  /** The lifetime of an assertion. */
  private final Duration lifetime;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param entityId our entity identifier
   * @param keys our Federation Entity Keys
   * @param lifetime the lifetime of an assertion, or {@code null} for {@link #DEFAULT_LIFETIME}
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if the entity identifier is not valid, or the lifetime is not positive
   */
  public PrivateKeyJwtAuthentication(final @NonNull EntityID entityId, final @NonNull FederationEntityKeys keys,
      final @Nullable Duration lifetime, final @Nullable ClockSettings clockSettings) {
    try {
      EntityIdentifierUtils.validate(Objects.requireNonNull(entityId, "entityId must not be null"));
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new IllegalArgumentException("Invalid entityId: " + e.getMessage(), e);
    }
    this.entityId = entityId;
    this.keys = Objects.requireNonNull(keys, "keys must not be null");
    this.lifetime = lifetime != null ? lifetime : DEFAULT_LIFETIME;
    if (!this.lifetime.isPositive()) {
      throw new IllegalArgumentException("lifetime must be positive");
    }
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Gives the entity that the assertions are made for.
   */
  @Override
  public @NonNull EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Authenticates with {@code private_key_jwt} if the endpoint accepts it.
   */
  @Override
  public @NonNull Optional<ClientAuthentication> authenticate(final @NonNull ClientAuthenticationRequest request)
      throws FederationSigningException {
    return Objects.requireNonNull(request, "request must not be null").accepts(METHOD)
        ? Optional.of(this.create(request))
        : Optional.empty();
  }

  /**
   * Makes a {@code private_key_jwt} authentication for a request, whatever methods the endpoint lists.
   *
   * @param request the request
   * @return the authentication
   * @throws FederationSigningException if the assertion cannot be signed
   */
  public @NonNull ClientAuthentication create(final @NonNull ClientAuthenticationRequest request)
      throws FederationSigningException {
    Objects.requireNonNull(request, "request must not be null");
    final Instant now = this.clockSettings.now();
    final JWTClaimsSet claims = new JWTClaimsSet.Builder()
        .issuer(this.entityId.getValue())
        .subject(this.entityId.getValue())
        .audience(request.getEntityId().getValue())
        .jwtID(UUID.randomUUID().toString())
        .issueTime(Date.from(now))
        .expirationTime(Date.from(now.plus(this.lifetime)))
        .build();
    final String assertion =
        this.keys.sign(claims, JOSEObjectType.JWT, request.getSigningAlgorithms()).serialize();
    return new ClientAuthentication(METHOD, null,
        Map.of(CLIENT_ASSERTION_TYPE, ASSERTION_TYPE, CLIENT_ASSERTION, assertion));
  }

}
