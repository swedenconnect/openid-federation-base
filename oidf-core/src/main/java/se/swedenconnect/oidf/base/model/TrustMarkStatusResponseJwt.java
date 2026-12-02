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
import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkStatus;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkStatusClaimsSet;

import java.time.Instant;
import java.util.Objects;

/**
 * A Trust Mark Status Response (OpenID Federation 1.0, Section 8.4.2). The specification defines no {@code exp} claim
 * for it.
 * <p>
 * Used instead of the Nimbus SDK's
 * {@link com.nimbusds.openid.connect.sdk.federation.api.TrustMarkStatusSuccessResponse}, which follows an earlier draft
 * where the response was a JSON object, not a signed JWT.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustMarkStatusResponseJwt extends AbstractFederationJwt {

  /** The {@code typ} of a Trust Mark Status Response. */
  public static final JOSEObjectType TYPE = new JOSEObjectType("trust-mark-status-response+jwt");

  /** The claims. */
  private final TrustMarkStatusClaimsSet claimsSet;

  /**
   * Constructor.
   *
   * @param jwt the signed JWT
   * @throws FederationValidationException if the JWT is not a valid Trust Mark Status Response
   */
  public TrustMarkStatusResponseJwt(final @NonNull SignedJWT jwt) throws FederationValidationException {
    super(jwt, TYPE);
    this.claimsSet = this.parseClaimsSet(TrustMarkStatusClaimsSet::new);
    TrustMarkJwt.parse(this.claimsSet.getTrustMark());
  }

  /**
   * Parses a Trust Mark Status Response.
   *
   * @param jwt the compact JWT
   * @return the response
   * @throws FederationValidationException if the JWT is not a valid Trust Mark Status Response
   */
  public static @NonNull TrustMarkStatusResponseJwt parse(final @NonNull String jwt)
      throws FederationValidationException {
    return new TrustMarkStatusResponseJwt(parseSignedJwt(jwt));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull TrustMarkStatusClaimsSet claims() {
    return this.claimsSet;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull TrustMarkStatusClaimsSet getClaimsSet() {
    return this.copyClaimsSet(TrustMarkStatusClaimsSet::new);
  }

  /**
   * Gets the trust mark the response is about, parsed from the claims set. It was checked when the response was
   * parsed, but is not verified.
   *
   * @return the trust mark
   */
  public @NonNull TrustMarkJwt getTrustMark() {
    return parseValidated(() -> TrustMarkJwt.parse(this.claimsSet.getTrustMark()));
  }

  /**
   * Gets the {@code status} claim.
   *
   * @return the status
   */
  public @NonNull TrustMarkStatus getStatus() {
    return this.claimsSet.getStatus();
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
