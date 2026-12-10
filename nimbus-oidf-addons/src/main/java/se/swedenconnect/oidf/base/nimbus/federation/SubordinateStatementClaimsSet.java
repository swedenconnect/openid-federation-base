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

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The claims of a Subordinate Statement, the Entity Statement a superior issues about an Immediate Subordinate
 * ({@code iss} and {@code sub} differ). Adds the claims of OpenID Federation 1.0, Section 3.1.3, and the
 * {@code registration_policy} claim of OpenID Federation Registration Policy 1.0, Section 2.
 *
 * @author Martin Lindström
 */
public class SubordinateStatementClaimsSet extends EntityStatementClaimsSet {

  /** The {@code registration_policy} claim name. */
  public static final String REGISTRATION_POLICY_CLAIM_NAME = "registration_policy";

  /** The claims that only an Entity Configuration may have. */
  private static final List<String> ENTITY_CONFIGURATION_CLAIMS = List.of(AUTHORITY_HINTS_CLAIM_NAME,
      TRUST_ANCHOR_HINTS_CLAIM_NAME, TRUST_MARKS_CLAIM_NAME, TRUST_MARK_ISSUERS_CLAIM_NAME,
      TRUST_MARK_OWNERS_CLAIM_NAME);

  /**
   * Constructor for a new claims set.
   *
   * @param iss the superior that issues the statement
   * @param sub the subordinate the statement is about
   * @param iat the issue time
   * @param exp the expiration time
   * @param jwks the subordinate's Federation Entity Keys; only the public keys are included
   */
  public SubordinateStatementClaimsSet(final @NonNull EntityID iss, final @NonNull EntityID sub,
      final @NonNull Date iat, final @NonNull Date exp, final @NonNull JWKSet jwks) {
    super(iss, sub, iat, exp, jwks);
  }

  /**
   * Constructor parsing and validating the claims of a JWT.
   *
   * @param jwtClaimsSet the claims
   * @throws ParseException if the claims are not valid for a Subordinate Statement
   */
  public SubordinateStatementClaimsSet(final @NonNull JWTClaimsSet jwtClaimsSet) throws ParseException {
    super(jwtClaimsSet);
  }

  /**
   * Validates the claims of an Entity Statement, that {@code iss} and {@code sub} differ, that no claims of an Entity
   * Configuration are present, and the claims of a Subordinate Statement.
   */
  @Override
  public void validateRequiredClaimsPresence() throws ParseException {
    super.validateRequiredClaimsPresence();
    if (this.isSelfStatement()) {
      throw new ParseException("Not a Subordinate Statement: iss and sub are the same");
    }
    ClaimsValidation.rejectClaims(this.claims, ENTITY_CONFIGURATION_CLAIMS, "Subordinate Statement");
    final Map<String, Object> constraints = ClaimsValidation.optionalObject(this.claims, CONSTRAINTS_CLAIM_NAME);
    if (constraints != null) {
      TrustChainConstraints.parse(constraints);
    }
    ClaimsValidation.optionalObjectOfObjects(this.claims, METADATA_POLICY_CLAIM_NAME);
    ClaimsValidation.optionalStrings(this.claims, METADATA_POLICY_CRIT_CLAIM_NAME);
    ClaimsValidation.optionalUri(this.claims, SOURCE_ENDPOINT_CLAIM_NAME);
    ClaimsValidation.toUris(this.claims.get(REGISTRATION_POLICY_CLAIM_NAME), REGISTRATION_POLICY_CLAIM_NAME);
  }

  /**
   * Gets the {@code constraints} claim.
   *
   * @return the constraints, or {@code null}
   */
  public @Nullable TrustChainConstraints getTrustChainConstraints() {
    try {
      final Map<String, Object> constraints = ClaimsValidation.optionalObject(this.claims, CONSTRAINTS_CLAIM_NAME);
      return constraints == null ? null : TrustChainConstraints.parse(constraints);
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Sets the {@code constraints} claim.
   *
   * @param constraints the constraints, or {@code null} to remove the claim
   */
  public void setTrustChainConstraints(final @Nullable TrustChainConstraints constraints) {
    this.setClaim(CONSTRAINTS_CLAIM_NAME, constraints == null ? null : constraints.toMap());
  }

  /**
   * Gets the {@code metadata_policy} claim.
   *
   * @return the metadata policy by Entity Type Identifier, or {@code null}
   */
  public @Nullable Map<String, Map<String, Object>> getMetadataPolicies() {
    try {
      return ClaimsValidation.optionalObjectOfObjects(this.claims, METADATA_POLICY_CLAIM_NAME);
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Sets the {@code metadata_policy} claim. The policies are written as given; they are checked when read with
   * {@link #getMetadataPolicy(EntityType)}.
   *
   * @param policies the metadata policy by Entity Type Identifier, or {@code null} to remove the claim
   */
  public void setMetadataPolicies(final @Nullable Map<String, Map<String, Object>> policies) {
    this.setClaim(METADATA_POLICY_CLAIM_NAME,
        policies == null || policies.isEmpty() ? null : new LinkedHashMap<>(policies));
  }

  /**
   * Gets the {@code metadata_policy_crit} claim.
   *
   * @return the critical metadata policy operators, or {@code null}
   */
  public @Nullable List<String> getMetadataPolicyCrit() {
    return this.getStringListClaim(METADATA_POLICY_CRIT_CLAIM_NAME);
  }

  /**
   * Sets the {@code metadata_policy_crit} claim.
   *
   * @param operators the critical metadata policy operators, or {@code null} to remove the claim
   * @throws IllegalArgumentException if the list is empty
   */
  public void setMetadataPolicyCrit(final @Nullable List<String> operators) {
    if (operators != null && operators.isEmpty()) {
      throw new IllegalArgumentException("metadata_policy_crit must not be empty");
    }
    this.setClaim(METADATA_POLICY_CRIT_CLAIM_NAME, operators);
  }

  /**
   * Gets the {@code registration_policy} claim: the registration policies that the issuer applied when it registered
   * the subject.
   *
   * @return the registration policies, or {@code null}
   */
  public @Nullable List<URI> getRegistrationPolicy() {
    try {
      return ClaimsValidation.toUris(this.claims.get(REGISTRATION_POLICY_CLAIM_NAME), REGISTRATION_POLICY_CLAIM_NAME);
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Sets the {@code registration_policy} claim.
   *
   * @param registrationPolicy the registration policies, or {@code null} to remove the claim
   * @throws IllegalArgumentException if the list is empty
   */
  public void setRegistrationPolicy(final @Nullable List<URI> registrationPolicy) {
    if (registrationPolicy != null && registrationPolicy.isEmpty()) {
      throw new IllegalArgumentException("registration_policy must not be empty");
    }
    this.setClaim(REGISTRATION_POLICY_CLAIM_NAME,
        registrationPolicy == null ? null : registrationPolicy.stream().map(URI::toString).toList());
  }

  /**
   * Gets the {@code source_endpoint} claim.
   *
   * @return the fetch endpoint the statement was issued from, or {@code null}
   */
  public @Nullable URI getSourceEndpoint() {
    return this.getURIClaim(SOURCE_ENDPOINT_CLAIM_NAME);
  }

  /**
   * Sets the {@code source_endpoint} claim.
   *
   * @param sourceEndpoint the fetch endpoint, or {@code null} to remove the claim
   */
  public void setSourceEndpoint(final @Nullable URI sourceEndpoint) {
    this.setURIClaim(SOURCE_ENDPOINT_CLAIM_NAME, sourceEndpoint);
  }

}
