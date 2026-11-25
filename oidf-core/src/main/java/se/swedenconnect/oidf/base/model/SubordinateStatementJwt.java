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

import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.SubordinateStatementClaimsSet;

/**
 * A Subordinate Statement: an Entity Statement that a superior issues about an Immediate Subordinate, where {@code iss}
 * and {@code sub} differ (OpenID Federation 1.0, Sections 3.1.1 and 3.1.3).
 *
 * @author Martin Lindström
 */
public class SubordinateStatementJwt extends EntityStatementJwt {

  /** The claims. */
  private final SubordinateStatementClaimsSet claimsSet;

  /**
   * Constructor.
   *
   * @param jwt the signed JWT
   * @throws FederationValidationException if the JWT is not a valid Subordinate Statement
   */
  public SubordinateStatementJwt(final @NonNull SignedJWT jwt) throws FederationValidationException {
    super(jwt);
    this.claimsSet = this.parseClaimsSet(SubordinateStatementClaimsSet::new);
    this.checkCommonEntityIds();
  }

  /**
   * Parses a Subordinate Statement.
   *
   * @param jwt the compact JWT
   * @return the Subordinate Statement
   * @throws FederationValidationException if the JWT is not a valid Subordinate Statement
   */
  public static @NonNull SubordinateStatementJwt parse(final @NonNull String jwt) throws FederationValidationException {
    return new SubordinateStatementJwt(parseSignedJwt(jwt));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull SubordinateStatementClaimsSet claims() {
    return this.claimsSet;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull SubordinateStatementClaimsSet getClaimsSet() {
    return this.copyClaimsSet(SubordinateStatementClaimsSet::new);
  }

}
