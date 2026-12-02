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
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.SignedJwksClaimsSet;

/**
 * A signed JWK Set (OpenID Federation 1.0, Section 5.2.1): the keys of an Entity Type of an entity, published at the
 * {@code signed_jwks_uri} of that Entity Type's metadata and signed with one of the entity's Federation Entity Keys.
 * {@code iat} and {@code exp} are optional, so {@link #getIssueTime()} may give {@code null}.
 * <p>
 * It has the same {@code typ} as the historical keys response ({@link HistoricalKeysJwt}), but other claims, so it is
 * a type of its own. It is verified with
 * {@link se.swedenconnect.oidf.base.FederationJwtVerifier#verifySignedJwks(SignedJwksJwt, EntityID, JWKSet)}.
 * </p>
 *
 * @author Martin Lindström
 */
public class SignedJwksJwt extends AbstractFederationJwt {

  /** The {@code typ} of a signed JWK Set. */
  public static final JOSEObjectType TYPE = new JOSEObjectType("jwk-set+jwt");

  /** The claims. */
  private final SignedJwksClaimsSet claimsSet;

  /**
   * Constructor.
   *
   * @param jwt the signed JWT
   * @throws FederationValidationException if the JWT is not a valid signed JWK Set
   */
  public SignedJwksJwt(final @NonNull SignedJWT jwt) throws FederationValidationException {
    super(jwt, TYPE);
    this.claimsSet = this.parseClaimsSet(SignedJwksClaimsSet::new);
    checkEntityId(this.claimsSet.getSubjectEntityId(), "sub");
  }

  /**
   * Parses a signed JWK Set.
   *
   * @param jwt the compact JWT
   * @return the signed JWK Set
   * @throws FederationValidationException if the JWT is not a valid signed JWK Set
   */
  public static @NonNull SignedJwksJwt parse(final @NonNull String jwt) throws FederationValidationException {
    return new SignedJwksJwt(parseSignedJwt(jwt));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull SignedJwksClaimsSet claims() {
    return this.claimsSet;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull SignedJwksClaimsSet getClaimsSet() {
    return this.copyClaimsSet(SignedJwksClaimsSet::new);
  }

  /**
   * Gets the {@code sub} claim, the entity that owns the keys.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getSubject() {
    return this.claimsSet.getSubjectEntityId();
  }

  /**
   * Gets the {@code keys} claim, the keys of the Entity Type.
   *
   * @return the keys
   */
  public @NonNull JWKSet getKeys() {
    return this.claimsSet.getKeys();
  }

}
