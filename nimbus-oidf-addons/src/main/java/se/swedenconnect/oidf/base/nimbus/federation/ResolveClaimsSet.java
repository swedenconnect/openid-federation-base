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
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.trust.TrustChain;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Date;
import java.util.List;
import java.util.Map;

/**
 * The claims of a resolve response (OpenID Federation 1.0, Section 8.3.2).
 * <p>
 * The {@link com.nimbusds.openid.connect.sdk.federation.api.ResolveClaimsSet} of the Nimbus SDK, which this class
 * extends, reads trust marks with the claim name {@code id} of an earlier draft instead of {@code trust_mark_type},
 * does not require the {@code trust_chain} claim, and parses the trust chain with the Entity Statement classes of the
 * Nimbus SDK, which follow the earlier draft too. The methods affected are deprecated here.
 * </p>
 *
 * @author Martin Lindström
 */
public class ResolveClaimsSet extends com.nimbusds.openid.connect.sdk.federation.api.ResolveClaimsSet {

  /**
   * Constructor for a new claims set.
   *
   * @param iss the resolver
   * @param sub the resolved entity
   * @param iat the issue time
   * @param exp the expiration time
   * @param metadata the resolved metadata by Entity Type Identifier
   * @param trustChain the trust chain, as compact JWTs from the subject to the Trust Anchor
   */
  public ResolveClaimsSet(final @NonNull EntityID iss, final @NonNull EntityID sub, final @NonNull Date iat,
      final @NonNull Date exp, final @NonNull Map<String, Object> metadata, final @NonNull List<String> trustChain) {
    super(iss, sub, iat, exp, new JSONObject(metadata));
    this.setTrustChainStatements(trustChain);
  }

  /**
   * Constructor parsing and validating the claims of a JWT.
   *
   * @param jwtClaimsSet the claims
   * @throws ParseException if the claims are not valid
   */
  public ResolveClaimsSet(final @NonNull JWTClaimsSet jwtClaimsSet) throws ParseException {
    super(jwtClaimsSet);
  }

  /**
   * Validates that {@code iss}, {@code sub}, {@code iat}, {@code exp}, {@code metadata} and {@code trust_chain} are
   * present, and that all claims of Section 8.3.2 that are present have valid values.
   */
  @Override
  public void validateRequiredClaimsPresence() throws ParseException {
    ClaimsValidation.requiredEntityId(this.claims, ISS_CLAIM_NAME);
    ClaimsValidation.requiredEntityId(this.claims, SUB_CLAIM_NAME);
    ClaimsValidation.requiredTime(this.claims, IAT_CLAIM_NAME);
    ClaimsValidation.requiredTime(this.claims, EXP_CLAIM_NAME);
    if (ClaimsValidation.optionalObjectOfObjects(this.claims, METADATA_CLAIM_NAME) == null) {
      throw new ParseException("Missing metadata claim");
    }
    final List<String> chain = ClaimsValidation.optionalStrings(this.claims, TRUST_CHAIN_CLAIM_NAME);
    if (chain == null || chain.isEmpty()) {
      throw new ParseException("Missing trust_chain claim");
    }
    ClaimsValidation.optionalTrustMarkEntries(this.claims, TRUST_MARKS_CLAIM_NAME);
  }

  /**
   * Gets the {@code metadata} claim, the resolved metadata.
   *
   * @return the metadata by Entity Type Identifier
   */
  public @NonNull Map<String, Map<String, Object>> getMetadata() {
    try {
      final Map<String, Map<String, Object>> metadata =
          ClaimsValidation.optionalObjectOfObjects(this.claims, METADATA_CLAIM_NAME);
      return metadata == null ? Map.of() : metadata;
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Gets the {@code trust_chain} claim.
   *
   * @return the trust chain, as compact JWTs from the subject to the Trust Anchor
   */
  public @NonNull List<String> getTrustChainStatements() {
    final List<String> chain = this.getStringListClaim(TRUST_CHAIN_CLAIM_NAME);
    return chain == null ? List.of() : chain;
  }

  /**
   * Sets the {@code trust_chain} claim.
   *
   * @param trustChain the trust chain, as compact JWTs from the subject to the Trust Anchor
   */
  public void setTrustChainStatements(final @NonNull List<String> trustChain) {
    this.setClaim(TRUST_CHAIN_CLAIM_NAME, List.copyOf(trustChain));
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
   * Gets the trust chain as Nimbus statements.
   *
   * @return the trust chain, or {@code null} if it cannot be parsed
   * @deprecated The Nimbus SDK parses the statements with its own Entity Statement classes, which follow an earlier
   *     draft and may reject valid statements. Use {@link #getTrustChainStatements()}.
   */
  @Deprecated
  @Override
  public @Nullable TrustChain getTrustChain() {
    return super.getTrustChain();
  }

  /**
   * Gets the trust marks as Nimbus entries.
   *
   * @return the trust marks, or {@code null}
   * @deprecated The Nimbus {@code TrustMarkEntry} uses the claim name {@code id}. Use {@link #getTrustMarkEntries()}.
   *     This method reads the {@code trust_marks} claim of the final specification.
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
   * @deprecated Use {@link #setTrustMarkEntries(List)}. This method writes the {@code trust_marks} claim of the final
   *     specification, with {@code trust_mark_type}.
   */
  @Deprecated
  @Override
  public void setTrustMarks(
      final @Nullable List<com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkEntry> marks) {
    this.setClaim(TRUST_MARKS_CLAIM_NAME, marks == null ? null : marks.stream()
        .map(mark -> new TrustMarkEntry(mark.getID().getValue(), mark.getTrustMark()).toMap())
        .toList());
  }

}
