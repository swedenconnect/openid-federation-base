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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The claims of an Entity Configuration, the Entity Statement an entity issues about itself ({@code iss} and
 * {@code sub} are the same). Adds the claims of OpenID Federation 1.0, Section 3.1.2.
 *
 * @author Martin Lindström
 */
public class EntityConfigurationClaimsSet extends EntityStatementClaimsSet {

  /** The claims that only a Subordinate Statement may have. */
  private static final List<String> SUBORDINATE_STATEMENT_CLAIMS = List.of(CONSTRAINTS_CLAIM_NAME,
      METADATA_POLICY_CLAIM_NAME, METADATA_POLICY_CRIT_CLAIM_NAME, SOURCE_ENDPOINT_CLAIM_NAME);

  /**
   * Constructor for a new claims set.
   *
   * @param entityId the entity identifier, used as both {@code iss} and {@code sub}
   * @param iat the issue time
   * @param exp the expiration time
   * @param jwks the entity's Federation Entity Keys; only the public keys are included
   */
  public EntityConfigurationClaimsSet(final @NonNull EntityID entityId, final @NonNull Date iat,
      final @NonNull Date exp, final @NonNull JWKSet jwks) {
    super(entityId, entityId, iat, exp, jwks);
  }

  /**
   * Constructor parsing and validating the claims of a JWT.
   *
   * @param jwtClaimsSet the claims
   * @throws ParseException if the claims are not valid for an Entity Configuration
   */
  public EntityConfigurationClaimsSet(final @NonNull JWTClaimsSet jwtClaimsSet) throws ParseException {
    super(jwtClaimsSet);
  }

  /**
   * Validates the claims of an Entity Statement, that {@code iss} and {@code sub} are the same, that no claims of a
   * Subordinate Statement are present, and the claims of an Entity Configuration.
   */
  @Override
  public void validateRequiredClaimsPresence() throws ParseException {
    super.validateRequiredClaimsPresence();
    if (!this.isSelfStatement()) {
      throw new ParseException("Not an Entity Configuration: iss and sub differ");
    }
    ClaimsValidation.rejectClaims(this.claims, SUBORDINATE_STATEMENT_CLAIMS, "Entity Configuration");
    ClaimsValidation.optionalEntityIds(this.claims, AUTHORITY_HINTS_CLAIM_NAME);
    ClaimsValidation.optionalEntityIds(this.claims, TRUST_ANCHOR_HINTS_CLAIM_NAME);
    ClaimsValidation.optionalTrustMarkEntries(this.claims, TRUST_MARKS_CLAIM_NAME);
    parseTrustMarkIssuers(this.claims);
    parseTrustMarkOwners(this.claims);
  }

  /**
   * Gets the {@code trust_anchor_hints} claim.
   *
   * @return the Trust Anchors trusted by the entity, or {@code null}
   */
  public @Nullable List<EntityID> getTrustAnchorHints() {
    try {
      return ClaimsValidation.optionalEntityIds(this.claims, TRUST_ANCHOR_HINTS_CLAIM_NAME);
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Sets the {@code trust_anchor_hints} claim.
   *
   * @param trustAnchorHints the Trust Anchors, or {@code null} to remove the claim
   */
  public void setTrustAnchorHints(final @Nullable List<EntityID> trustAnchorHints) {
    this.setClaim(TRUST_ANCHOR_HINTS_CLAIM_NAME,
        trustAnchorHints == null ? null : trustAnchorHints.stream().map(EntityID::getValue).toList());
  }

  /**
   * Gets the {@code trust_marks} claim.
   *
   * @return the trust marks, or {@code null}
   */
  public @Nullable List<TrustMarkEntry> getTrustMarkEntries() {
    try {
      return ClaimsValidation.optionalTrustMarkEntries(this.claims, TRUST_MARKS_CLAIM_NAME);
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Sets the {@code trust_marks} claim.
   *
   * @param trustMarks the trust marks, or {@code null} to remove the claim
   */
  public void setTrustMarkEntries(final @Nullable List<TrustMarkEntry> trustMarks) {
    this.setClaim(TRUST_MARKS_CLAIM_NAME,
        trustMarks == null ? null : trustMarks.stream().map(TrustMarkEntry::toMap).toList());
  }

  /**
   * Gets the {@code trust_mark_issuers} claim of a Trust Anchor.
   *
   * @return the trusted issuers by trust mark type, or {@code null}; an empty list means that anyone may issue
   */
  public @Nullable Map<String, List<EntityID>> getTrustMarkIssuers() {
    try {
      return parseTrustMarkIssuers(this.claims);
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Sets the {@code trust_mark_issuers} claim.
   *
   * @param issuers the trusted issuers by trust mark type, or {@code null} to remove the claim
   */
  public void setTrustMarkIssuers(final @Nullable Map<String, List<EntityID>> issuers) {
    if (issuers == null) {
      this.setClaim(TRUST_MARK_ISSUERS_CLAIM_NAME, null);
      return;
    }
    final Map<String, Object> claim = new LinkedHashMap<>();
    issuers.forEach((type, list) -> claim.put(type, list.stream().map(EntityID::getValue).toList()));
    this.setClaim(TRUST_MARK_ISSUERS_CLAIM_NAME, claim);
  }

  /**
   * Gets the {@code trust_mark_owners} claim of a Trust Anchor.
   *
   * @return the owners by trust mark type, or {@code null}
   */
  public @Nullable Map<String, TrustMarkOwner> getTrustMarkOwners() {
    try {
      return parseTrustMarkOwners(this.claims);
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Sets the {@code trust_mark_owners} claim.
   *
   * @param owners the owners by trust mark type, or {@code null} to remove the claim
   */
  public void setTrustMarkOwners(final @Nullable Map<String, TrustMarkOwner> owners) {
    if (owners == null) {
      this.setClaim(TRUST_MARK_OWNERS_CLAIM_NAME, null);
      return;
    }
    final Map<String, Object> claim = new LinkedHashMap<>();
    owners.forEach((type, owner) -> claim.put(type, owner.toMap()));
    this.setClaim(TRUST_MARK_OWNERS_CLAIM_NAME, claim);
  }

  /**
   * Parses the {@code trust_mark_issuers} claim.
   *
   * @param claims the claims
   * @return the issuers by trust mark type, or {@code null}
   * @throws ParseException if the claim is not valid
   */
  private static @Nullable Map<String, List<EntityID>> parseTrustMarkIssuers(final @NonNull Map<String, Object> claims)
      throws ParseException {
    final Map<String, Object> claim = ClaimsValidation.optionalObject(claims, TRUST_MARK_ISSUERS_CLAIM_NAME);
    if (claim == null) {
      return null;
    }
    final Map<String, List<EntityID>> result = new LinkedHashMap<>();
    for (final Map.Entry<String, Object> entry : claim.entrySet()) {
      final String name = TRUST_MARK_ISSUERS_CLAIM_NAME + "." + entry.getKey();
      final List<String> issuers = ClaimsValidation.toStrings(entry.getValue(), name);
      if (issuers == null) {
        throw new ParseException("%s must be an array".formatted(name));
      }
      final List<EntityID> entityIds = new ArrayList<>();
      for (final String issuer : issuers) {
        entityIds.add(ClaimsValidation.toEntityId(issuer, name));
      }
      result.put(entry.getKey(), Collections.unmodifiableList(entityIds));
    }
    return Collections.unmodifiableMap(result);
  }

  /**
   * Parses the {@code trust_mark_owners} claim.
   *
   * @param claims the claims
   * @return the owners by trust mark type, or {@code null}
   * @throws ParseException if the claim is not valid
   */
  private static @Nullable Map<String, TrustMarkOwner> parseTrustMarkOwners(final @NonNull Map<String, Object> claims)
      throws ParseException {
    final Map<String, Object> claim = ClaimsValidation.optionalObject(claims, TRUST_MARK_OWNERS_CLAIM_NAME);
    if (claim == null) {
      return null;
    }
    final Map<String, TrustMarkOwner> result = new LinkedHashMap<>();
    for (final Map.Entry<String, Object> entry : claim.entrySet()) {
      result.put(entry.getKey(), TrustMarkOwner.parse(
          ClaimsValidation.toObject(entry.getValue(), TRUST_MARK_OWNERS_CLAIM_NAME + "." + entry.getKey())));
    }
    return Collections.unmodifiableMap(result);
  }

}
