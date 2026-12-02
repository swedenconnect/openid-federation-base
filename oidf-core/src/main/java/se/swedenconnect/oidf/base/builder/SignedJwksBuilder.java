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
package se.swedenconnect.oidf.base.builder;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;
import se.swedenconnect.oidf.base.nimbus.federation.SignedJwksClaimsSet;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.nimbus.JwkTransformerFunction;

import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Builder for a signed JWK Set (OpenID Federation 1.0, Section 5.2.1): the keys of an Entity Type of an entity, to be
 * published at its {@code signed_jwks_uri}, signed with the entity's Federation Entity Keys. Both {@code iss} and
 * {@code sub} are the entity.
 * <p>
 * The set has no {@code exp} unless one is chosen with {@link #lifetime(Duration)} or {@link #expirationTime(Instant)}.
 * Only the public parts of the keys are included, and the keys must follow the {@code use} rule
 * ({@link FederationJwtVerifier#checkKeyUse(JWKSet)}).
 * </p>
 *
 * @author Martin Lindström
 */
public class SignedJwksBuilder extends AbstractStatementBuilder<SignedJwksBuilder, SignedJwksJwt> {

  /** The claims of Section 5.2.1. */
  private static final Set<String> DEFINED_CLAIM_NAMES = Set.of(SignedJwksClaimsSet.ISS_CLAIM_NAME,
      SignedJwksClaimsSet.SUB_CLAIM_NAME, SignedJwksClaimsSet.IAT_CLAIM_NAME, SignedJwksClaimsSet.EXP_CLAIM_NAME,
      SignedJwksClaimsSet.KEYS_CLAIM_NAME);

  /** The entity that owns the keys. */
  private final EntityID entityId;

  /** The keys of the Entity Type. */
  private final JWKSet jwks;

  /** The lifetime, if chosen. */
  private @Nullable Duration lifetime;

  /** The expiration time, if chosen. */
  private @Nullable Instant expirationTime;

  /**
   * Constructor.
   *
   * @param entityId the entity that owns the keys
   * @param jwks the keys of the Entity Type; only their public parts are included
   * @param keys the entity's Federation Entity Keys, which sign the set
   * @throws IllegalArgumentException if the entity identifier is not valid
   */
  public SignedJwksBuilder(final @NonNull EntityID entityId, final @NonNull JWKSet jwks,
      final @NonNull FederationEntityKeys keys) {
    super(keys);
    this.entityId = checkEntityId(entityId, "entityId");
    this.jwks = Objects.requireNonNull(jwks, "jwks must not be null").toPublicJWKSet();
  }

  /**
   * Constructor taking the keys of the Entity Type as credentials, which are made public JWKs with a
   * {@link JwkTransformerFunction}.
   *
   * @param entityId the entity that owns the keys
   * @param credentials the credentials of the Entity Type
   * @param jwkFunction the function that makes the JWKs, or {@code null} for
   *     {@link CredentialFederationEntityKeys#defaultJwkFunction()}, which leaves out the certificate chain and sets no
   *     {@code use}
   * @param keys the entity's Federation Entity Keys, which sign the set
   * @throws IllegalArgumentException if the entity identifier is not valid
   */
  public SignedJwksBuilder(final @NonNull EntityID entityId, final @NonNull Collection<PkiCredential> credentials,
      final @Nullable JwkTransformerFunction jwkFunction, final @NonNull FederationEntityKeys keys) {
    this(entityId, toJwkSet(credentials, jwkFunction), keys);
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull SignedJwksBuilder self() {
    return this;
  }

  /**
   * Gets the claim names of OpenID Federation 1.0, Section 5.2.1.
   */
  @Override
  protected @NonNull Set<String> getDefinedClaimNames() {
    return DEFINED_CLAIM_NAMES;
  }

  /**
   * Gives the set an {@code exp} the given time after {@code iat}. Replaces an earlier choice of expiration.
   *
   * @param lifetime the lifetime
   * @return this builder
   * @throws IllegalArgumentException if the lifetime is not positive
   */
  public @NonNull SignedJwksBuilder lifetime(final @NonNull Duration lifetime) {
    if (Objects.requireNonNull(lifetime, "lifetime must not be null").isNegative() || lifetime.isZero()) {
      throw new IllegalArgumentException("lifetime must be positive");
    }
    this.lifetime = lifetime;
    this.expirationTime = null;
    return this;
  }

  /**
   * Gives the set a fixed {@code exp}. Replaces an earlier choice of expiration.
   *
   * @param expirationTime the expiration time, which must be after the issue time when the set is built
   * @return this builder
   */
  public @NonNull SignedJwksBuilder expirationTime(final @NonNull Instant expirationTime) {
    this.expirationTime = Objects.requireNonNull(expirationTime, "expirationTime must not be null");
    this.lifetime = null;
    return this;
  }

  /**
   * Builds and signs the set.
   *
   * @throws IllegalStateException if the keys break the {@code use} rule, or a fixed expiration time is not after the
   *     issue time
   */
  @Override
  public @NonNull SignedJwksJwt build() throws FederationSigningException {
    try {
      FederationJwtVerifier.checkKeyUse(this.jwks);
    }
    catch (final FederationValidationException e) {
      throw new IllegalStateException(e.getMessage(), e);
    }
    final Instant iat = this.now();
    final Instant exp = this.lifetime != null ? iat.plus(this.lifetime) : this.expirationTime;
    if (exp != null && !exp.isAfter(iat)) {
      throw new IllegalStateException("The expiration time %s of the signed JWK Set of %s is not after its issue time"
          .formatted(exp, this.entityId));
    }
    final SignedJwksClaimsSet claimsSet = new SignedJwksClaimsSet(this.entityId, this.entityId, Date.from(iat),
        exp != null ? Date.from(exp) : null, this.jwks);
    return toStatement(SignedJwksJwt::new, this.sign(toJwtClaimsSet(claimsSet), SignedJwksJwt.TYPE));
  }

  /**
   * Makes a JWK Set of public keys from credentials.
   *
   * @param credentials the credentials
   * @param jwkFunction the function that makes the JWKs, or {@code null} for the default
   * @return the JWK Set
   */
  private static @NonNull JWKSet toJwkSet(final @NonNull Collection<PkiCredential> credentials,
      final @Nullable JwkTransformerFunction jwkFunction) {
    final JwkTransformerFunction function =
        jwkFunction != null ? jwkFunction : CredentialFederationEntityKeys.defaultJwkFunction();
    final List<JWK> keys = Objects.requireNonNull(credentials, "credentials must not be null").stream()
        .map(c -> c.transform(function).toPublicJWK())
        .toList();
    return new JWKSet(keys);
  }

}
