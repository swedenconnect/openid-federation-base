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
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkDelegationClaimsSet;

import java.time.Instant;
import java.util.Objects;

/**
 * A Trust Mark delegation JWT (OpenID Federation 1.0, Section 7.2.1), issued by the owner of a trust mark type to allow
 * another entity to issue trust marks of that type. The Nimbus SDK has no class for it.
 *
 * @author Martin Lindström
 */
public class TrustMarkDelegationJwt extends AbstractFederationJwt {

  /** The {@code typ} of a Trust Mark delegation JWT. */
  public static final JOSEObjectType TYPE = new JOSEObjectType("trust-mark-delegation+jwt");

  /** The claims. */
  private final TrustMarkDelegationClaimsSet claimsSet;

  /**
   * Constructor.
   *
   * @param jwt the signed JWT
   * @throws FederationValidationException if the JWT is not a valid Trust Mark delegation JWT
   */
  public TrustMarkDelegationJwt(final @NonNull SignedJWT jwt) throws FederationValidationException {
    super(jwt, TYPE);
    this.claimsSet = this.parseClaimsSet(TrustMarkDelegationClaimsSet::new);
    checkEntityId(this.getSubject(), "sub");
  }

  /**
   * Parses a Trust Mark delegation JWT.
   *
   * @param jwt the compact JWT
   * @return the delegation
   * @throws FederationValidationException if the JWT is not a valid Trust Mark delegation JWT
   */
  public static @NonNull TrustMarkDelegationJwt parse(final @NonNull String jwt) throws FederationValidationException {
    return new TrustMarkDelegationJwt(parseSignedJwt(jwt));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull TrustMarkDelegationClaimsSet claims() {
    return this.claimsSet;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull TrustMarkDelegationClaimsSet getClaimsSet() {
    return this.copyClaimsSet(TrustMarkDelegationClaimsSet::new);
  }

  /**
   * Gets the {@code sub} claim, the entity the delegation applies to.
   *
   * @return the subject
   */
  public @NonNull EntityID getSubject() {
    return new EntityID(this.claimsSet.getSubject());
  }

  /**
   * Gets the {@code trust_mark_type} claim.
   *
   * @return the trust mark type
   */
  public @NonNull String getTrustMarkType() {
    return this.claimsSet.getTrustMarkType();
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
