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
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.trust.constraints.EntityIDConstraint;
import com.nimbusds.openid.connect.sdk.federation.trust.constraints.LeafEntityTypeConstraint;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.nimbus.policy.MetadataPolicy;

import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The claims of an Entity Statement (OpenID Federation 1.0, Section 3.1), with the subclasses
 * {@link EntityConfigurationClaimsSet} and {@link SubordinateStatementClaimsSet}. This class holds the claims that both
 * may have (Section 3.1.1).
 * <p>
 * The {@link com.nimbusds.openid.connect.sdk.federation.entities.EntityStatementClaimsSet} of the Nimbus SDK, which
 * this class extends, follows an earlier draft of the specification. It uses the claim names
 * {@code trust_marks_issuers}, {@code policy_language_crit} and {@code trust_anchor_id} instead of
 * {@code trust_mark_issuers}, {@code metadata_policy_crit} and {@code trust_anchor}, uses {@code id} instead of
 * {@code trust_mark_type} in trust marks and {@code allowed_leaf_entity_types} instead of
 * {@code allowed_entity_types} in constraints, lacks {@code trust_anchor_hints}, {@code trust_mark_owners} and
 * {@code source_endpoint}, and requires metadata in every Entity Configuration. The methods for the old claim names
 * are deprecated here and read and write the claims of the final specification.
 * </p>
 * <p>
 * When parsed, all claims of the final specification are checked, so that the getters do not fail.
 * </p>
 *
 * @author Martin Lindström
 */
public abstract class EntityStatementClaimsSet
    extends com.nimbusds.openid.connect.sdk.federation.entities.EntityStatementClaimsSet {

  /** The {@code trust_mark_issuers} claim name. */
  public static final String TRUST_MARK_ISSUERS_CLAIM_NAME = "trust_mark_issuers";

  /** The {@code trust_mark_owners} claim name. */
  public static final String TRUST_MARK_OWNERS_CLAIM_NAME = "trust_mark_owners";

  /** The {@code trust_anchor_hints} claim name. */
  public static final String TRUST_ANCHOR_HINTS_CLAIM_NAME = "trust_anchor_hints";

  /** The {@code metadata_policy_crit} claim name. */
  public static final String METADATA_POLICY_CRIT_CLAIM_NAME = "metadata_policy_crit";

  /** The {@code source_endpoint} claim name. */
  public static final String SOURCE_ENDPOINT_CLAIM_NAME = "source_endpoint";

  /** The {@code trust_anchor} claim name (Explicit Registration responses). */
  public static final String TRUST_ANCHOR_CLAIM_NAME = "trust_anchor";

  /** The claims defined by OpenID Federation 1.0, Section 3.1. */
  private static final Set<String> STD_CLAIM_NAMES = Set.of(ISS_CLAIM_NAME, SUB_CLAIM_NAME, IAT_CLAIM_NAME,
      EXP_CLAIM_NAME, JWKS_CLAIM_NAME, AUD_CLAIM_NAME, METADATA_CLAIM_NAME, CRITICAL_CLAIM_NAME,
      AUTHORITY_HINTS_CLAIM_NAME, TRUST_ANCHOR_HINTS_CLAIM_NAME, TRUST_MARKS_CLAIM_NAME, TRUST_MARK_ISSUERS_CLAIM_NAME,
      TRUST_MARK_OWNERS_CLAIM_NAME, CONSTRAINTS_CLAIM_NAME, METADATA_POLICY_CLAIM_NAME,
      METADATA_POLICY_CRIT_CLAIM_NAME, SOURCE_ENDPOINT_CLAIM_NAME, TRUST_ANCHOR_CLAIM_NAME);

  /**
   * Constructor for a new claims set.
   *
   * @param iss the issuer
   * @param sub the subject
   * @param iat the issue time
   * @param exp the expiration time
   * @param jwks the subject's Federation Entity Keys; only the public keys are included
   */
  protected EntityStatementClaimsSet(final @NonNull EntityID iss, final @NonNull EntityID sub,
      final @NonNull Date iat, final @NonNull Date exp, final @NonNull JWKSet jwks) {
    super(iss, sub, iat, exp, Objects.requireNonNull(jwks, "jwks must not be null"));
  }

  /**
   * Constructor parsing and validating the claims of a JWT.
   *
   * @param jwtClaimsSet the claims
   * @throws ParseException if the claims are not valid
   */
  protected EntityStatementClaimsSet(final @NonNull JWTClaimsSet jwtClaimsSet) throws ParseException {
    super(jwtClaimsSet);
  }

  /**
   * Parses the claims of an Entity Statement, giving an {@link EntityConfigurationClaimsSet} if {@code iss} and
   * {@code sub} are the same and a {@link SubordinateStatementClaimsSet} otherwise.
   *
   * @param jwtClaimsSet the claims
   * @return the claims set
   * @throws ParseException if the claims are not valid
   */
  public static @NonNull EntityStatementClaimsSet parse(final @NonNull JWTClaimsSet jwtClaimsSet)
      throws ParseException {
    return jwtClaimsSet.getIssuer() != null && jwtClaimsSet.getIssuer().equals(jwtClaimsSet.getSubject())
        ? new EntityConfigurationClaimsSet(jwtClaimsSet)
        : new SubordinateStatementClaimsSet(jwtClaimsSet);
  }

  /**
   * Gets the names of the claims defined by OpenID Federation 1.0, Section 3.1. Hides the method of the Nimbus class.
   *
   * @return the claim names
   */
  public static @NonNull Set<String> getStandardClaimNames() {
    return STD_CLAIM_NAMES;
  }

  /**
   * Validates the claims: that {@code iss}, {@code sub}, {@code iat}, {@code exp} and {@code jwks} are present, and
   * that all claims of the final specification that are present have valid values. Subclasses add their own claims.
   * Unlike the Nimbus SDK, metadata is not required.
   */
  @Override
  public void validateRequiredClaimsPresence() throws ParseException {
    ClaimsValidation.requiredEntityId(this.claims, ISS_CLAIM_NAME);
    ClaimsValidation.requiredEntityId(this.claims, SUB_CLAIM_NAME);
    ClaimsValidation.requiredTime(this.claims, IAT_CLAIM_NAME);
    ClaimsValidation.requiredTime(this.claims, EXP_CLAIM_NAME);
    if (ClaimsValidation.optionalJwkSet(this.claims, JWKS_CLAIM_NAME) == null) {
      throw new ParseException("Missing jwks claim");
    }
    ClaimsValidation.optionalObjectOfObjects(this.claims, METADATA_CLAIM_NAME);
    ClaimsValidation.optionalStrings(this.claims, CRITICAL_CLAIM_NAME);
    ClaimsValidation.optionalEntityId(this.claims, TRUST_ANCHOR_CLAIM_NAME);
  }

  /**
   * Gets the {@code metadata} claim.
   *
   * @return the metadata by Entity Type Identifier, or {@code null}
   */
  public @Nullable Map<String, Map<String, Object>> getMetadata() {
    try {
      return ClaimsValidation.optionalObjectOfObjects(this.claims, METADATA_CLAIM_NAME);
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Gets the metadata for one Entity Type.
   *
   * @param entityType the Entity Type Identifier, for example {@code openid_provider}
   * @return the metadata, or {@code null}
   */
  public @Nullable Map<String, Object> getMetadata(final @NonNull String entityType) {
    final Map<String, Map<String, Object>> metadata = this.getMetadata();
    return metadata == null ? null : metadata.get(entityType);
  }

  /**
   * Sets the metadata for one Entity Type. The metadata is written as given.
   *
   * @param entityType the Entity Type
   * @param metadata the metadata, or {@code null} to remove the metadata for the Entity Type
   */
  public void setMetadata(final @NonNull EntityType entityType, final @Nullable Map<String, Object> metadata) {
    Objects.requireNonNull(entityType, "entityType must not be null");
    final Map<String, Object> claim = new LinkedHashMap<>();
    final Map<String, Map<String, Object>> current = this.getMetadata();
    if (current != null) {
      claim.putAll(current);
    }
    if (metadata == null) {
      claim.remove(entityType.getValue());
    }
    else {
      claim.put(entityType.getValue(), new LinkedHashMap<>(metadata));
    }
    this.setClaim(METADATA_CLAIM_NAME, claim.isEmpty() ? null : claim);
  }

  /**
   * Sets the metadata for one Entity Type. Overrides the method of the Nimbus class, which writes a {@code null}
   * value instead of removing the metadata, so that it works as {@link #setMetadata(EntityType, Map)}.
   *
   * @param entityType the Entity Type
   * @param metadata the metadata, or {@code null} to remove the metadata for the Entity Type
   */
  @Override
  public void setMetadata(final @NonNull EntityType entityType, final net.minidev.json.@Nullable JSONObject metadata) {
    this.setMetadata(entityType, (Map<String, Object>) metadata);
  }

  /**
   * Gets the {@code trust_anchor} claim of an Explicit Registration response.
   *
   * @return the Trust Anchor, or {@code null}
   */
  public @Nullable EntityID getTrustAnchor() {
    try {
      return ClaimsValidation.optionalEntityId(this.claims, TRUST_ANCHOR_CLAIM_NAME);
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Sets the {@code trust_anchor} claim of an Explicit Registration response.
   *
   * @param trustAnchor the Trust Anchor, or {@code null} to remove the claim
   */
  public void setTrustAnchor(final @Nullable EntityID trustAnchor) {
    this.setClaim(TRUST_ANCHOR_CLAIM_NAME, trustAnchor == null ? null : trustAnchor.getValue());
  }

  /**
   * Gets the metadata policy for an Entity Type, parsed with the operators of {@code nimbus-oidf-addons}
   * ({@link MetadataPolicy}) and the {@code metadata_policy_crit} claim. The Nimbus SDK uses its own
   * operators, which differ from the specification.
   *
   * @param type the Entity Type
   * @return the metadata policy, or {@code null} if there is none
   * @throws PolicyViolationException if an operator listed in {@code metadata_policy_crit} is not supported, or if
   *     the operators of a parameter cannot be combined
   * @throws RuntimeParseException if the policy cannot be parsed
   */
  @Override
  public @Nullable MetadataPolicy getMetadataPolicy(final @NonNull EntityType type) throws PolicyViolationException {
    final net.minidev.json.JSONObject policies = this.getMetadataPolicyJSONObject();
    final Object policy = policies == null ? null : policies.get(type.getValue());
    if (policy == null) {
      return null;
    }
    if (!(policy instanceof final Map<?, ?> map)) {
      throw new RuntimeParseException("Invalid metadata policy for " + type,
          new ParseException("The metadata policy for %s is not a JSON object".formatted(type)));
    }
    try {
      final List<String> crit = this.getStringListClaim(METADATA_POLICY_CRIT_CLAIM_NAME);
      @SuppressWarnings("unchecked") final Map<String, Object> typedPolicy = (Map<String, Object>) map;
      return MetadataPolicy.parse(typedPolicy, crit == null ? List.of() : crit);
    }
    catch (final ParseException e) {
      throw new RuntimeParseException(
          "The metadata policy for %s cannot be parsed: %s".formatted(type, e.getMessage()), e);
    }
  }

  /**
   * Gets the trust marks as Nimbus entries.
   *
   * @return the trust marks, or {@code null}
   * @deprecated The Nimbus {@code TrustMarkEntry} uses the claim name {@code id}. Use
   *     {@link EntityConfigurationClaimsSet#getTrustMarkEntries()}. This method reads the {@code trust_marks} claim of
   *     the final specification.
   */
  @Deprecated
  @Override
  public @Nullable List<com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkEntry> getTrustMarks() {
    try {
      final List<TrustMarkEntry> entries = ClaimsValidation.optionalTrustMarkEntries(this.claims,
          TRUST_MARKS_CLAIM_NAME);
      return entries == null ? null : entries.stream().map(TrustMarkEntry::toNimbus).toList();
    }
    catch (final ParseException e) {
      return null;
    }
  }

  /**
   * Sets the trust marks from Nimbus entries.
   *
   * @param marks the trust marks, or {@code null} to remove the claim
   * @deprecated Use {@link EntityConfigurationClaimsSet#setTrustMarkEntries(List)}. This method writes the
   *     {@code trust_marks} claim of the final specification, with {@code trust_mark_type}.
   */
  @Deprecated
  @Override
  public void setTrustMarks(
      final @Nullable List<com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkEntry> marks) {
    this.setClaim(TRUST_MARKS_CLAIM_NAME, marks == null ? null : marks.stream()
        .map(mark -> new TrustMarkEntry(mark.getID().getValue(), mark.getTrustMark()).toMap())
        .toList());
  }

  /**
   * Gets the trust mark issuers.
   *
   * @return the issuers by trust mark type, or {@code null}
   * @deprecated The Nimbus SDK reads the claim {@code trust_marks_issuers} of an earlier draft. Use
   *     {@link EntityConfigurationClaimsSet#getTrustMarkIssuers()}. This method reads {@code trust_mark_issuers}.
   */
  @Deprecated
  @Override
  public @Nullable Map<Identifier, List<Issuer>> getTrustMarksIssuers() {
    final Map<String, Object> claim = this.getJSONObjectClaim(TRUST_MARK_ISSUERS_CLAIM_NAME);
    if (claim == null) {
      return null;
    }
    final Map<Identifier, List<Issuer>> result = new LinkedHashMap<>();
    for (final Map.Entry<String, Object> entry : claim.entrySet()) {
      try {
        final List<String> issuers = ClaimsValidation.toStrings(entry.getValue(), TRUST_MARK_ISSUERS_CLAIM_NAME);
        result.put(new Identifier(entry.getKey()),
            issuers == null ? List.of() : issuers.stream().map(Issuer::new).toList());
      }
      catch (final ParseException e) {
        return null;
      }
    }
    return result;
  }

  /**
   * Sets the trust mark issuers.
   *
   * @param issuers the issuers by trust mark type, or {@code null} to remove the claim
   * @deprecated Use {@link EntityConfigurationClaimsSet#setTrustMarkIssuers(Map)}. This method writes
   *     {@code trust_mark_issuers}.
   */
  @Deprecated
  @Override
  public void setTrustMarksIssuers(final @Nullable Map<Identifier, List<Issuer>> issuers) {
    if (issuers == null) {
      this.setClaim(TRUST_MARK_ISSUERS_CLAIM_NAME, null);
      return;
    }
    final Map<String, Object> claim = new LinkedHashMap<>();
    issuers.forEach((type, list) -> claim.put(type.getValue(), Issuer.toStringList(list)));
    this.setClaim(TRUST_MARK_ISSUERS_CLAIM_NAME, claim);
  }

  /**
   * Gets the critical metadata policy operators.
   *
   * @return the operator names, or {@code null}
   * @deprecated The Nimbus SDK reads the claim {@code policy_language_crit} of an earlier draft. Use
   *     {@link SubordinateStatementClaimsSet#getMetadataPolicyCrit()}. This method reads {@code metadata_policy_crit}.
   */
  @Deprecated
  @Override
  public @Nullable List<String> getCriticalPolicyExtensions() {
    return this.getStringListClaim(METADATA_POLICY_CRIT_CLAIM_NAME);
  }

  /**
   * Sets the critical metadata policy operators.
   *
   * @param extNames the operator names, or {@code null} to remove the claim
   * @deprecated Use {@link SubordinateStatementClaimsSet#setMetadataPolicyCrit(List)}. This method writes
   *     {@code metadata_policy_crit}.
   */
  @Deprecated
  @Override
  public void setCriticalPolicyExtensions(final @Nullable List<String> extNames) {
    if (extNames != null && extNames.isEmpty()) {
      throw new IllegalArgumentException("metadata_policy_crit must not be empty");
    }
    this.setClaim(METADATA_POLICY_CRIT_CLAIM_NAME, extNames);
  }

  /**
   * Gets the Trust Anchor of an Explicit Registration response.
   *
   * @return the Trust Anchor, or {@code null}
   * @deprecated The Nimbus SDK reads the claim {@code trust_anchor_id} of an earlier draft. Use
   *     {@link #getTrustAnchor()}. This method reads {@code trust_anchor}.
   */
  @Deprecated
  @Override
  public @Nullable EntityID getTrustAnchorID() {
    try {
      return ClaimsValidation.optionalEntityId(this.claims, TRUST_ANCHOR_CLAIM_NAME);
    }
    catch (final ParseException e) {
      return null;
    }
  }

  /**
   * Sets the Trust Anchor of an Explicit Registration response.
   *
   * @param trustAnchorID the Trust Anchor, or {@code null} to remove the claim
   * @deprecated Use {@link #setTrustAnchor(EntityID)}. This method writes {@code trust_anchor}.
   */
  @Deprecated
  @Override
  public void setTrustAnchorID(final @Nullable EntityID trustAnchorID) {
    this.setTrustAnchor(trustAnchorID);
  }

  /**
   * Gets the constraints as a Nimbus object.
   *
   * @return the constraints, or {@code null}
   * @deprecated The Nimbus {@code TrustChainConstraints} uses {@code allowed_leaf_entity_types}, and naming
   *     constraints in the form of entity identifier patterns. Use
   *     {@link SubordinateStatementClaimsSet#getTrustChainConstraints()}. This method reads the {@code constraints}
   *     claim of the final specification, with {@code allowed_entity_types}, and turns the domain names of
   *     {@code naming_constraints} into {@code https} patterns ({@code .example.com} becomes
   *     {@code https://.example.com}).
   */
  @Deprecated
  @Override
  public com.nimbusds.openid.connect.sdk.federation.trust.constraints.@Nullable TrustChainConstraints
      getConstraints() {
    final Map<String, Object> claim = this.getJSONObjectClaim(CONSTRAINTS_CLAIM_NAME);
    if (claim == null) {
      return null;
    }
    try {
      final TrustChainConstraints constraints = TrustChainConstraints.parse(claim);
      return new com.nimbusds.openid.connect.sdk.federation.trust.constraints.TrustChainConstraints(
          constraints.maxPathLength() == null ? -1 : constraints.maxPathLength(),
          toEntityIdConstraints(constraints.permitted()), toEntityIdConstraints(constraints.excluded()),
          LeafEntityTypeConstraint.parse(constraints.allowedEntityTypes()));
    }
    catch (final ParseException e) {
      return null;
    }
  }

  /**
   * Sets the constraints from a Nimbus object.
   *
   * @param constraints the constraints, or {@code null} to remove the claim
   * @deprecated Use {@link SubordinateStatementClaimsSet#setTrustChainConstraints(TrustChainConstraints)}. This method
   *     writes the {@code constraints} claim of the final specification, with {@code allowed_entity_types}.
   */
  @Deprecated
  @Override
  public void setConstraints(
      final com.nimbusds.openid.connect.sdk.federation.trust.constraints.@Nullable TrustChainConstraints constraints) {
    if (constraints == null) {
      this.setClaim(CONSTRAINTS_CLAIM_NAME, null);
      return;
    }
    this.setClaim(CONSTRAINTS_CLAIM_NAME, new TrustChainConstraints(
        constraints.getMaxPathLength() < 0 ? null : constraints.getMaxPathLength(),
        toStrings(constraints.getPermittedEntityIDs()), toStrings(constraints.getExcludedEntityIDs()),
        constraints.getLeafEntityTypeConstraint().allowsAny()
            ? null
            : constraints.getLeafEntityTypeConstraint().getAllowedAsStringList()).toMap());
  }

  /**
   * Turns the domain names of {@code naming_constraints} into Nimbus entity identifier constraints, with {@code https}
   * added.
   *
   * @param names the domain names, or {@code null}
   * @return the constraints, or {@code null}
   * @throws ParseException if a name gives no valid constraint
   */
  private static @Nullable List<EntityIDConstraint> toEntityIdConstraints(final @Nullable List<String> names)
      throws ParseException {
    if (names == null) {
      return null;
    }
    final List<EntityIDConstraint> result = new ArrayList<>();
    for (final String name : names) {
      result.add(EntityIDConstraint.parse("https://" + name));
    }
    return result;
  }

  /**
   * Turns Nimbus entity identifier constraints into the domain names of {@code naming_constraints}, with the scheme
   * removed.
   *
   * @param constraints the constraints
   * @return the domain names, or {@code null} if there are none
   */
  private static @Nullable List<String> toStrings(final @NonNull List<EntityIDConstraint> constraints) {
    return constraints.isEmpty()
        ? null
        : constraints.stream().map(c -> c.toString().replaceFirst("^https?://", "")).toList();
  }

}
