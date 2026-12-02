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
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkClaimsSet;

import java.time.Instant;
import java.util.Objects;

/**
 * A Trust Mark (OpenID Federation 1.0, Section 7). An {@code exp} claim is optional; a trust mark without one does not
 * expire.
 * <p>
 * The Nimbus SDK has no class for a signed trust mark, and its
 * {@link com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkClaimsSet} follows an earlier draft of the
 * specification.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustMarkJwt extends AbstractFederationJwt {

  /** The {@code typ} of a Trust Mark. */
  public static final JOSEObjectType TYPE = new JOSEObjectType("trust-mark+jwt");

  /** The claims. */
  private final TrustMarkClaimsSet claimsSet;

  /**
   * Constructor.
   *
   * @param jwt the signed JWT
   * @throws FederationValidationException if the JWT is not a valid Trust Mark
   */
  public TrustMarkJwt(final @NonNull SignedJWT jwt) throws FederationValidationException {
    super(jwt, TYPE);
    this.claimsSet = this.parseClaimsSet(TrustMarkClaimsSet::new);
    checkEntityId(this.getSubject(), "sub");
    this.parseDelegation();
  }

  /**
   * Parses a Trust Mark.
   *
   * @param jwt the compact JWT
   * @return the trust mark
   * @throws FederationValidationException if the JWT is not a valid Trust Mark
   */
  public static @NonNull TrustMarkJwt parse(final @NonNull String jwt) throws FederationValidationException {
    return new TrustMarkJwt(parseSignedJwt(jwt));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull TrustMarkClaimsSet claims() {
    return this.claimsSet;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull TrustMarkClaimsSet getClaimsSet() {
    return this.copyClaimsSet(TrustMarkClaimsSet::new);
  }

  /**
   * Gets the {@code sub} claim, the entity the trust mark applies to.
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
   * Gets the delegation of the {@code delegation} claim, parsed from the claims set. It was checked when the trust
   * mark was parsed, but is not verified.
   *
   * @return the delegation, or {@code null}
   */
  public @Nullable TrustMarkDelegationJwt getDelegation() {
    return parseValidated(this::parseDelegation);
  }

  /**
   * Parses the {@code delegation} claim.
   *
   * @return the delegation, or {@code null}
   * @throws FederationValidationException if the delegation is not valid
   */
  private @Nullable TrustMarkDelegationJwt parseDelegation() throws FederationValidationException {
    final String delegation = this.claimsSet.getDelegation();
    return delegation == null ? null : TrustMarkDelegationJwt.parse(delegation);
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
