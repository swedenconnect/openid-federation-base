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
package se.swedenconnect.oidf.base.model;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSet;

import java.text.ParseException;
import java.time.Instant;
import java.util.Objects;

/**
 * An Entity Statement (OpenID Federation 1.0, Section 3): an {@link EntityConfigurationJwt}, where {@code iss} and
 * {@code sub} are the same, or a {@link SubordinateStatementJwt}.
 * <p>
 * Used instead of the Nimbus SDK's {@link com.nimbusds.openid.connect.sdk.federation.entities.EntityStatement}, which
 * is final and follows an earlier draft of the specification.
 * </p>
 *
 * @author Martin Lindström
 */
public abstract class EntityStatementJwt extends AbstractFederationJwt {

  /** The {@code typ} of an Entity Statement. */
  public static final JOSEObjectType TYPE = new JOSEObjectType("entity-statement+jwt");

  /**
   * Constructor.
   *
   * @param jwt the signed JWT
   * @throws FederationValidationException if the JWT does not have the right headers
   */
  protected EntityStatementJwt(final @NonNull SignedJWT jwt) throws FederationValidationException {
    super(jwt, TYPE);
  }

  /**
   * Parses an Entity Statement, giving an {@link EntityConfigurationJwt} if {@code iss} and {@code sub} are the same
   * and a {@link SubordinateStatementJwt} otherwise.
   *
   * @param jwt the compact JWT
   * @return the Entity Statement
   * @throws FederationValidationException if the JWT is not a valid Entity Statement
   */
  public static @NonNull EntityStatementJwt parse(final @NonNull String jwt) throws FederationValidationException {
    return parse(parseSignedJwt(jwt));
  }

  /**
   * Gives an {@link EntityConfigurationJwt} for a signed JWT if {@code iss} and {@code sub} are the same, and a
   * {@link SubordinateStatementJwt} otherwise.
   *
   * @param jwt the signed JWT
   * @return the Entity Statement
   * @throws FederationValidationException if the JWT is not a valid Entity Statement
   */
  public static @NonNull EntityStatementJwt parse(final @NonNull SignedJWT jwt) throws FederationValidationException {
    final JWTClaimsSet claims;
    try {
      claims = Objects.requireNonNull(jwt, "jwt must not be null").getJWTClaimsSet();
    }
    catch (final ParseException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWT, "The JWT has no valid claims: " + e.getMessage(),
          e);
    }
    return claims.getIssuer() != null && claims.getIssuer().equals(claims.getSubject())
        ? new EntityConfigurationJwt(jwt)
        : new SubordinateStatementJwt(jwt);
  }

  /** {@inheritDoc} */
  @Override
  public abstract @NonNull EntityStatementClaimsSet getClaimsSet();

  /** {@inheritDoc} */
  @Override
  protected abstract @NonNull EntityStatementClaimsSet claims();

  /**
   * Gets the {@code sub} claim.
   *
   * @return the subject
   */
  public @NonNull EntityID getSubject() {
    return this.claims().getSubjectEntityID();
  }

  /**
   * Gets the {@code jwks} claim, the subject's Federation Entity Keys.
   *
   * @return the JWK Set
   */
  public @NonNull JWKSet getJwks() {
    return this.claims().getJWKSet();
  }

  /**
   * Gets the {@code exp} claim, which is required in an Entity Statement.
   */
  @Override
  public @NonNull Instant getExpirationTime() {
    return Objects.requireNonNull(super.getExpirationTime());
  }

  /**
   * Checks the entity identifiers that both kinds of Entity Statement may have.
   *
   * @throws FederationValidationException if an entity identifier is not valid
   */
  protected void checkCommonEntityIds() throws FederationValidationException {
    checkEntityId(this.claims().getSubjectEntityID(), "sub");
    checkEntityId(this.claims().getTrustAnchor(), "trust_anchor");
  }

  /**
   * Gets the {@code iat} claim, which is required in this statement type.
   *
   * @return the issue time
   */
  @Override
  public @NonNull Instant getIssueTime() {
    return Objects.requireNonNull(super.getIssueTime(), "iat is validated when parsed");
  }

}
