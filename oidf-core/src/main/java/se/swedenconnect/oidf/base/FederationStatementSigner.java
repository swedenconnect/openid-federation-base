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

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.claims.CommonClaimsSet;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.model.AbstractFederationJwt;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.EntityConfigurationClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.SignedJwksClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.SubordinateStatementClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkClaimsSet;

import java.util.Objects;

/**
 * Signs the claims sets of federation statements with an entity's Federation Entity Keys and gives the same typed
 * statement as parsing does. The {@code typ} header is set for each type of statement, and the {@code kid} header is
 * the key that signs.
 *
 * @author Martin Lindström
 */
public class FederationStatementSigner {

  /** The keys that sign. */
  private final FederationEntityKeys keys;

  /**
   * Constructor.
   *
   * @param keys the entity's Federation Entity Keys
   */
  public FederationStatementSigner(final @NonNull FederationEntityKeys keys) {
    this.keys = Objects.requireNonNull(keys, "keys must not be null");
  }

  /**
   * Signs an Entity Configuration.
   *
   * @param claimsSet the claims set
   * @return the Entity Configuration
   * @throws IllegalArgumentException if the claims set is not a valid Entity Configuration
   * @throws FederationSigningException if there is no key to sign with, or the signing fails
   */
  public @NonNull EntityConfigurationJwt sign(final @NonNull EntityConfigurationClaimsSet claimsSet)
      throws FederationSigningException {
    return this.sign(claimsSet, EntityStatementJwt.TYPE, EntityConfigurationJwt::new);
  }

  /**
   * Signs a Subordinate Statement.
   *
   * @param claimsSet the claims set
   * @return the Subordinate Statement
   * @throws IllegalArgumentException if the claims set is not a valid Subordinate Statement
   * @throws FederationSigningException if there is no key to sign with, or the signing fails
   */
  public @NonNull SubordinateStatementJwt sign(final @NonNull SubordinateStatementClaimsSet claimsSet)
      throws FederationSigningException {
    return this.sign(claimsSet, EntityStatementJwt.TYPE, SubordinateStatementJwt::new);
  }

  /**
   * Signs a trust mark.
   *
   * @param claimsSet the claims set
   * @return the trust mark
   * @throws IllegalArgumentException if the claims set is not a valid trust mark
   * @throws FederationSigningException if there is no key to sign with, or the signing fails
   */
  public @NonNull TrustMarkJwt sign(final @NonNull TrustMarkClaimsSet claimsSet) throws FederationSigningException {
    return this.sign(claimsSet, TrustMarkJwt.TYPE, TrustMarkJwt::new);
  }

  /**
   * Signs a signed JWK Set.
   *
   * @param claimsSet the claims set
   * @return the signed JWK Set
   * @throws IllegalArgumentException if the claims set is not a valid signed JWK Set
   * @throws FederationSigningException if there is no key to sign with, or the signing fails
   */
  public @NonNull SignedJwksJwt sign(final @NonNull SignedJwksClaimsSet claimsSet) throws FederationSigningException {
    return this.sign(claimsSet, SignedJwksJwt.TYPE, SignedJwksJwt::new);
  }

  /**
   * Signs a claims set and parses the result into a statement.
   *
   * @param claimsSet the claims set
   * @param type the {@code typ} header
   * @param parser parses the signed JWT
   * @param <S> the type of the statement
   * @return the statement
   * @throws IllegalArgumentException if the claims set is not a valid statement of the type
   * @throws FederationSigningException if there is no key to sign with, or the signing fails
   */
  private <S extends AbstractFederationJwt> @NonNull S sign(final @NonNull CommonClaimsSet claimsSet,
      final @NonNull JOSEObjectType type, final @NonNull StatementParser<S> parser) throws FederationSigningException {
    final JWTClaimsSet claims;
    try {
      claims = Objects.requireNonNull(claimsSet, "claimsSet must not be null").toJWTClaimsSet();
    }
    catch (final ParseException e) {
      throw new IllegalArgumentException("Invalid claims: " + e.getMessage(), e);
    }
    final SignedJWT jwt = this.keys.sign(claims, type);
    try {
      return parser.parse(jwt);
    }
    catch (final FederationValidationException e) {
      throw new IllegalArgumentException("The claims set is not a valid %s: %s".formatted(type, e.getMessage()), e);
    }
  }

  /**
   * Parses a signed JWT into a statement.
   *
   * @param <S> the type of the statement
   */
  @FunctionalInterface
  private interface StatementParser<S extends AbstractFederationJwt> {

    /**
     * Parses the signed JWT.
     *
     * @param jwt the signed JWT
     * @return the statement
     * @throws FederationValidationException if the JWT is not a valid statement
     */
    @NonNull S parse(@NonNull SignedJWT jwt) throws FederationValidationException;
  }

}
