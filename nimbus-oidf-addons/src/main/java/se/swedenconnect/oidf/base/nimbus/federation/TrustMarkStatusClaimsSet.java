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
package se.swedenconnect.oidf.base.nimbus.federation;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.claims.CommonClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;

import java.util.Date;
import java.util.Objects;

/**
 * The claims of a Trust Mark Status Response (OpenID Federation 1.0, Section 8.4.2).
 * <p>
 * The Nimbus SDK has {@link com.nimbusds.openid.connect.sdk.federation.api.TrustMarkStatusSuccessResponse}, which
 * follows an earlier draft where the response was a JSON object with an {@code active} member. In the final
 * specification, the response is a signed JWT with a {@code status} claim.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustMarkStatusClaimsSet extends CommonClaimsSet {

  /** The {@code trust_mark} claim name. */
  public static final String TRUST_MARK_CLAIM_NAME = "trust_mark";

  /** The {@code status} claim name. */
  public static final String STATUS_CLAIM_NAME = "status";

  /**
   * Constructor for a new claims set.
   *
   * @param iss the issuer of the response
   * @param iat the issue time
   * @param trustMark the trust mark JWT the response is about
   * @param status the status
   */
  public TrustMarkStatusClaimsSet(final @NonNull EntityID iss, final @NonNull Date iat,
      final @NonNull String trustMark, final @NonNull TrustMarkStatus status) {
    super();
    this.setClaim(ISS_CLAIM_NAME, Objects.requireNonNull(iss, "iss must not be null").getValue());
    this.setDateClaim(IAT_CLAIM_NAME, Objects.requireNonNull(iat, "iat must not be null"));
    this.setClaim(TRUST_MARK_CLAIM_NAME, Objects.requireNonNull(trustMark, "trustMark must not be null"));
    this.setClaim(STATUS_CLAIM_NAME, Objects.requireNonNull(status, "status must not be null").value());
  }

  /**
   * Constructor parsing and validating the claims of a JWT.
   *
   * @param jwtClaimsSet the claims
   * @throws ParseException if the claims are not valid
   */
  public TrustMarkStatusClaimsSet(final @NonNull JWTClaimsSet jwtClaimsSet) throws ParseException {
    super(JSONObjectUtils.toJSONObject(jwtClaimsSet));
    this.validateRequiredClaimsPresence();
  }

  /**
   * Validates that {@code iss}, {@code iat}, {@code trust_mark} and {@code status} are present and valid.
   *
   * @throws ParseException if a claim is missing or not valid
   */
  public void validateRequiredClaimsPresence() throws ParseException {
    ClaimsValidation.requiredEntityId(this.claims, ISS_CLAIM_NAME);
    ClaimsValidation.requiredTime(this.claims, IAT_CLAIM_NAME);
    ClaimsValidation.requiredString(this.claims, TRUST_MARK_CLAIM_NAME);
    ClaimsValidation.requiredString(this.claims, STATUS_CLAIM_NAME);
  }

  /**
   * Gets the {@code trust_mark} claim, the trust mark JWT the response is about.
   *
   * @return the trust mark JWT
   */
  public @NonNull String getTrustMark() {
    return this.getStringClaim(TRUST_MARK_CLAIM_NAME);
  }

  /**
   * Gets the {@code status} claim.
   *
   * @return the status
   */
  public @NonNull TrustMarkStatus getStatus() {
    return new TrustMarkStatus(this.getStringClaim(STATUS_CLAIM_NAME));
  }

}
