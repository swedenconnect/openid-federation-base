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
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.HistoricalKeysClaimsSet;

import java.time.Instant;
import java.util.Objects;

/**
 * A historical keys response (OpenID Federation 1.0, Section 8.7.2): the Federation Entity Keys that an entity no
 * longer uses, signed with one of its current keys. It has no {@code sub} and no {@code exp}.
 * <p>
 * Each key has an expiration time, and may be revoked; see {@link HistoricalKeysClaimsSet}. The keys are used to
 * verify statements that were signed before a key rotation.
 * </p>
 *
 * @author Martin Lindström
 */
public class HistoricalKeysJwt extends AbstractFederationJwt {

  /** The {@code typ} of a historical keys response. */
  public static final JOSEObjectType TYPE = new JOSEObjectType("jwk-set+jwt");

  /** The claims. */
  private final HistoricalKeysClaimsSet claimsSet;

  /**
   * Constructor.
   *
   * @param jwt the signed JWT
   * @throws FederationValidationException if the JWT is not a valid historical keys response
   */
  public HistoricalKeysJwt(final @NonNull SignedJWT jwt) throws FederationValidationException {
    super(jwt, TYPE);
    this.claimsSet = this.parseClaimsSet(HistoricalKeysClaimsSet::new);
  }

  /**
   * Parses a historical keys response.
   *
   * @param jwt the compact JWT
   * @return the response
   * @throws FederationValidationException if the JWT is not a valid historical keys response
   */
  public static @NonNull HistoricalKeysJwt parse(final @NonNull String jwt) throws FederationValidationException {
    return new HistoricalKeysJwt(parseSignedJwt(jwt));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull HistoricalKeysClaimsSet claims() {
    return this.claimsSet;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull HistoricalKeysClaimsSet getClaimsSet() {
    return this.copyClaimsSet(HistoricalKeysClaimsSet::new);
  }

  /**
   * Gets the historical keys, with their expiration times and any revocation.
   *
   * @return the keys
   */
  public @NonNull JWKSet getKeys() {
    return this.claimsSet.getKeys();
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
