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
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Date;
import java.util.Objects;

/**
 * The claims of a Trust Mark (OpenID Federation 1.0, Section 7.1).
 * <p>
 * The {@link com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkClaimsSet} of the Nimbus SDK, which this
 * class extends, follows an earlier draft of the specification. It uses the claim name {@code id} instead of
 * {@code trust_mark_type} and lacks {@code delegation}. {@link #getID()} is deprecated here and reads
 * {@code trust_mark_type}.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustMarkClaimsSet extends com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkClaimsSet {

  /** The {@code trust_mark_type} claim name. */
  public static final String TRUST_MARK_TYPE_CLAIM_NAME = "trust_mark_type";

  /** The {@code delegation} claim name. */
  public static final String DELEGATION_CLAIM_NAME = "delegation";

  /**
   * Constructor for a new claims set.
   *
   * @param iss the trust mark issuer
   * @param sub the entity the trust mark applies to
   * @param trustMarkType the trust mark type
   * @param iat the issue time
   */
  public TrustMarkClaimsSet(final @NonNull EntityID iss, final @NonNull EntityID sub,
      final @NonNull String trustMarkType, final @NonNull Date iat) {
    super(new Issuer(iss.getValue()), new Subject(sub.getValue()),
        new Identifier(Objects.requireNonNull(trustMarkType, "trustMarkType must not be null")), iat);
    this.claims.remove(ID_CLAIM_NAME);
    this.setClaim(TRUST_MARK_TYPE_CLAIM_NAME, trustMarkType);
  }

  /**
   * Constructor parsing and validating the claims of a JWT.
   *
   * @param jwtClaimsSet the claims
   * @throws ParseException if the claims are not valid
   */
  public TrustMarkClaimsSet(final @NonNull JWTClaimsSet jwtClaimsSet) throws ParseException {
    super(jwtClaimsSet);
  }

  /**
   * Validates that {@code iss}, {@code sub}, {@code trust_mark_type} and {@code iat} are present, and that all claims
   * of Section 7.1 that are present have valid values.
   */
  @Override
  public void validateRequiredClaimsPresence() throws ParseException {
    ClaimsValidation.requiredEntityId(this.claims, ISS_CLAIM_NAME);
    ClaimsValidation.requiredEntityId(this.claims, SUB_CLAIM_NAME);
    ClaimsValidation.requiredString(this.claims, TRUST_MARK_TYPE_CLAIM_NAME);
    ClaimsValidation.requiredTime(this.claims, IAT_CLAIM_NAME);
    ClaimsValidation.optionalTime(this.claims, EXP_CLAIM_NAME);
    ClaimsValidation.optionalUri(this.claims, LOGO_URI_CLAIM_NAME);
    ClaimsValidation.optionalUri(this.claims, REF_CLAIM_NAME);
    ClaimsValidation.optionalString(this.claims, DELEGATION_CLAIM_NAME);
  }

  /**
   * Gets the {@code trust_mark_type} claim.
   *
   * @return the trust mark type
   */
  public @NonNull String getTrustMarkType() {
    return this.getStringClaim(TRUST_MARK_TYPE_CLAIM_NAME);
  }

  /**
   * Gets the trust mark type.
   *
   * @return the trust mark type
   * @deprecated The Nimbus SDK reads the claim {@code id} of an earlier draft. Use {@link #getTrustMarkType()}. This
   *     method reads {@code trust_mark_type}.
   */
  @Deprecated
  @Override
  public @Nullable Identifier getID() {
    final String type = this.getStringClaim(TRUST_MARK_TYPE_CLAIM_NAME);
    return type == null || type.isBlank() ? null : new Identifier(type);
  }

  /**
   * Gets the {@code delegation} claim, a Trust Mark delegation JWT.
   *
   * @return the delegation JWT, or {@code null}
   */
  public @Nullable String getDelegation() {
    return this.getStringClaim(DELEGATION_CLAIM_NAME);
  }

  /**
   * Sets the {@code delegation} claim.
   *
   * @param delegation the delegation JWT, or {@code null} to remove the claim
   */
  public void setDelegation(final @Nullable String delegation) {
    this.setClaim(DELEGATION_CLAIM_NAME, delegation);
  }

}
