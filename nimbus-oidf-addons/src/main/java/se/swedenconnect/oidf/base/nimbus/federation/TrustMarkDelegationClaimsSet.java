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
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.Date;
import java.util.Objects;

/**
 * The claims of a Trust Mark delegation JWT (OpenID Federation 1.0, Section 7.2.1). The Nimbus SDK has no class for
 * it.
 *
 * @author Martin Lindström
 */
public class TrustMarkDelegationClaimsSet extends CommonClaimsSet {

  /** The {@code exp} claim name. */
  public static final String EXP_CLAIM_NAME = "exp";

  /** The {@code ref} claim name. */
  public static final String REF_CLAIM_NAME = "ref";

  /**
   * Constructor for a new claims set.
   *
   * @param iss the owner of the trust mark type
   * @param sub the entity the delegation applies to, the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param iat the issue time
   */
  public TrustMarkDelegationClaimsSet(final @NonNull EntityID iss, final @NonNull EntityID sub,
      final @NonNull String trustMarkType, final @NonNull Date iat) {
    super();
    this.setClaim(ISS_CLAIM_NAME, Objects.requireNonNull(iss, "iss must not be null").getValue());
    this.setClaim(SUB_CLAIM_NAME, Objects.requireNonNull(sub, "sub must not be null").getValue());
    this.setClaim(TrustMarkClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME,
        Objects.requireNonNull(trustMarkType, "trustMarkType must not be null"));
    this.setDateClaim(IAT_CLAIM_NAME, Objects.requireNonNull(iat, "iat must not be null"));
  }

  /**
   * Constructor parsing and validating the claims of a JWT.
   *
   * @param jwtClaimsSet the claims
   * @throws ParseException if the claims are not valid
   */
  public TrustMarkDelegationClaimsSet(final @NonNull JWTClaimsSet jwtClaimsSet) throws ParseException {
    super(JSONObjectUtils.toJSONObject(jwtClaimsSet));
    this.validateRequiredClaimsPresence();
  }

  /**
   * Validates that {@code iss}, {@code sub}, {@code trust_mark_type} and {@code iat} are present, and that all claims
   * of Section 7.2.1 that are present have valid values.
   *
   * @throws ParseException if a claim is missing or not valid
   */
  public void validateRequiredClaimsPresence() throws ParseException {
    ClaimsValidation.requiredEntityId(this.claims, ISS_CLAIM_NAME);
    ClaimsValidation.requiredEntityId(this.claims, SUB_CLAIM_NAME);
    ClaimsValidation.requiredString(this.claims, TrustMarkClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME);
    ClaimsValidation.requiredTime(this.claims, IAT_CLAIM_NAME);
    ClaimsValidation.optionalTime(this.claims, EXP_CLAIM_NAME);
    ClaimsValidation.optionalUri(this.claims, REF_CLAIM_NAME);
  }

  /**
   * Gets the {@code trust_mark_type} claim.
   *
   * @return the trust mark type
   */
  public @NonNull String getTrustMarkType() {
    return this.getStringClaim(TrustMarkClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME);
  }

  /**
   * Gets the {@code exp} claim.
   *
   * @return the expiration time, or {@code null} if the delegation does not expire
   */
  public @Nullable Date getExpirationTime() {
    return this.getDateClaim(EXP_CLAIM_NAME);
  }

  /**
   * Sets the {@code exp} claim.
   *
   * @param exp the expiration time, or {@code null} to remove the claim
   */
  public void setExpirationTime(final @Nullable Date exp) {
    this.setDateClaim(EXP_CLAIM_NAME, exp);
  }

  /**
   * Gets the {@code ref} claim.
   *
   * @return the reference, or {@code null}
   */
  public @Nullable URI getReference() {
    return this.getURIClaim(REF_CLAIM_NAME);
  }

  /**
   * Sets the {@code ref} claim.
   *
   * @param ref the reference, or {@code null} to remove the claim
   */
  public void setReference(final @Nullable URI ref) {
    this.setURIClaim(REF_CLAIM_NAME, ref);
  }

}
