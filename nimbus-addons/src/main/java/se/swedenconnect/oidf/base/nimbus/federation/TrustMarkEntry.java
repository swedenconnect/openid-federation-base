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

import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import org.jspecify.annotations.NonNull;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * An element of the {@code trust_marks} claim (OpenID Federation 1.0, Section 3.1.2): a trust mark and its type.
 * <p>
 * Replaces {@link com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkEntry}, which uses the claim name
 * {@code id} of an earlier draft instead of {@code trust_mark_type}, and cannot be extended since it is final.
 * </p>
 *
 * @param trustMarkType the trust mark type
 * @param trustMark the signed trust mark
 * @author Martin Lindström
 */
public record TrustMarkEntry(@NonNull String trustMarkType, @NonNull SignedJWT trustMark) {

  /**
   * Constructor.
   *
   * @param trustMarkType the trust mark type
   * @param trustMark the signed trust mark
   */
  public TrustMarkEntry {
    Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    Objects.requireNonNull(trustMark, "trustMark must not be null");
  }

  /**
   * Parses an element of the {@code trust_marks} claim. The {@code trust_mark_type} must match the
   * {@code trust_mark_type} claim of the trust mark.
   *
   * @param entry the element
   * @return the trust mark entry
   * @throws ParseException if the element is not valid
   */
  public static @NonNull TrustMarkEntry parse(final @NonNull Map<String, Object> entry) throws ParseException {
    final String type = ClaimsValidation.requiredString(entry, "trust_mark_type");
    final String jwt = ClaimsValidation.requiredString(entry, "trust_mark");
    final SignedJWT trustMark;
    final Object trustMarkType;
    try {
      trustMark = SignedJWT.parse(jwt);
      trustMarkType = trustMark.getJWTClaimsSet().getClaim(TrustMarkClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME);
    }
    catch (final java.text.ParseException e) {
      throw new ParseException("The trust_mark is not a signed JWT: " + e.getMessage(), e);
    }
    if (!type.equals(trustMarkType)) {
      throw new ParseException("The trust_mark_type %s does not match the trust mark's %s".formatted(type,
          trustMarkType));
    }
    return new TrustMarkEntry(type, trustMark);
  }

  /**
   * Two entries are equal if they have the same type and the same compact trust mark JWT.
   */
  @Override
  public boolean equals(final Object other) {
    return other instanceof final TrustMarkEntry entry && this.trustMarkType.equals(entry.trustMarkType)
        && this.trustMark.serialize().equals(entry.trustMark.serialize());
  }

  /** {@inheritDoc} */
  @Override
  public int hashCode() {
    return Objects.hash(this.trustMarkType, this.trustMark.serialize());
  }

  /**
   * Gives the entry as JSON.
   *
   * @return the entry
   */
  public @NonNull Map<String, Object> toMap() {
    final Map<String, Object> map = new LinkedHashMap<>();
    map.put("trust_mark_type", this.trustMarkType);
    map.put("trust_mark", this.trustMark.serialize());
    return map;
  }

  /**
   * Gives the corresponding Nimbus object, for the deprecated methods of the claims sets.
   *
   * @return the Nimbus trust mark entry
   */
  com.nimbusds.openid.connect.sdk.federation.trust.marks.@NonNull TrustMarkEntry toNimbus() {
    return new com.nimbusds.openid.connect.sdk.federation.trust.marks.TrustMarkEntry(
        new Identifier(this.trustMarkType), this.trustMark);
  }

}
