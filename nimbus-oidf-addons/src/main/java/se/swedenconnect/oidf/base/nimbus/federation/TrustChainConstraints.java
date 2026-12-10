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

import com.nimbusds.oauth2.sdk.ParseException;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The {@code constraints} claim of a Subordinate Statement (OpenID Federation 1.0, Section 6.2), with the
 * {@code registration_policy} constraint of OpenID Federation Registration Policy 1.0, Section 3. Other constraint
 * parameters are ignored.
 * <p>
 * Replaces {@link com.nimbusds.openid.connect.sdk.federation.trust.constraints.TrustChainConstraints}, which uses the
 * parameter {@code allowed_leaf_entity_types} of an earlier draft instead of {@code allowed_entity_types}, and cannot
 * be extended since it is final.
 * </p>
 *
 * @param maxPathLength {@code max_path_length}, or {@code null} if not set
 * @param permitted the {@code permitted} names of {@code naming_constraints}, or {@code null} if not set
 * @param excluded the {@code excluded} names of {@code naming_constraints}, or {@code null} if not set
 * @param allowedEntityTypes {@code allowed_entity_types}, or {@code null} if not set
 * @param registrationPolicy the rules of {@code registration_policy}, or {@code null} if not set
 * @author Martin Lindström
 */
public record TrustChainConstraints(
    @Nullable Integer maxPathLength,
    @Nullable List<String> permitted,
    @Nullable List<String> excluded,
    @Nullable List<String> allowedEntityTypes,
    @Nullable List<RegistrationPolicyRule> registrationPolicy) {

  /**
   * Constructor.
   *
   * @param maxPathLength {@code max_path_length}, or {@code null} if not set
   * @param permitted the {@code permitted} names of {@code naming_constraints}, or {@code null} if not set
   * @param excluded the {@code excluded} names of {@code naming_constraints}, or {@code null} if not set
   * @param allowedEntityTypes {@code allowed_entity_types}, or {@code null} if not set
   * @param registrationPolicy the rules of {@code registration_policy}, or {@code null} if not set
   */
  public TrustChainConstraints {
    registrationPolicy = registrationPolicy == null ? null : List.copyOf(registrationPolicy);
  }

  /**
   * Constructor for constraints without {@code registration_policy}.
   *
   * @param maxPathLength {@code max_path_length}, or {@code null} if not set
   * @param permitted the {@code permitted} names of {@code naming_constraints}, or {@code null} if not set
   * @param excluded the {@code excluded} names of {@code naming_constraints}, or {@code null} if not set
   * @param allowedEntityTypes {@code allowed_entity_types}, or {@code null} if not set
   */
  public TrustChainConstraints(final @Nullable Integer maxPathLength, final @Nullable List<String> permitted,
      final @Nullable List<String> excluded, final @Nullable List<String> allowedEntityTypes) {
    this(maxPathLength, permitted, excluded, allowedEntityTypes, null);
  }

  /**
   * Parses the {@code constraints} claim.
   *
   * @param constraints the claim value
   * @return the constraints
   * @throws ParseException if a constraint has an invalid value
   */
  public static @NonNull TrustChainConstraints parse(final @NonNull Map<String, Object> constraints)
      throws ParseException {
    Integer maxPathLength = null;
    final Object maxPath = constraints.get("max_path_length");
    if (maxPath != null) {
      if (!(maxPath instanceof final Number number) || number.doubleValue() != Math.floor(number.doubleValue())
          || number.longValue() < 0 || number.longValue() > Integer.MAX_VALUE) {
        throw new ParseException("max_path_length must be an integer greater than or equal to zero");
      }
      maxPathLength = number.intValue();
    }
    List<String> permitted = null;
    List<String> excluded = null;
    final Map<String, Object> naming = ClaimsValidation.optionalObject(constraints, "naming_constraints");
    if (naming != null) {
      permitted = ClaimsValidation.optionalStrings(naming, "permitted");
      excluded = ClaimsValidation.optionalStrings(naming, "excluded");
    }
    List<RegistrationPolicyRule> registrationPolicy = null;
    final Object rules = constraints.get("registration_policy");
    if (rules != null) {
      if (!(rules instanceof final List<?> list)) {
        throw new ParseException("registration_policy must be an array of rules");
      }
      registrationPolicy = new ArrayList<>();
      for (final Object rule : list) {
        registrationPolicy.add(RegistrationPolicyRule.parse(ClaimsValidation.toObject(rule, "registration_policy")));
      }
    }
    return new TrustChainConstraints(maxPathLength, permitted, excluded,
        ClaimsValidation.optionalStrings(constraints, "allowed_entity_types"), registrationPolicy);
  }

  /**
   * Gives the constraints as JSON.
   *
   * @return the constraints
   */
  public @NonNull Map<String, Object> toMap() {
    final Map<String, Object> map = new LinkedHashMap<>();
    if (this.maxPathLength != null) {
      map.put("max_path_length", this.maxPathLength);
    }
    if (this.permitted != null || this.excluded != null) {
      final Map<String, Object> naming = new LinkedHashMap<>();
      if (this.permitted != null) {
        naming.put("permitted", this.permitted);
      }
      if (this.excluded != null) {
        naming.put("excluded", this.excluded);
      }
      map.put("naming_constraints", naming);
    }
    if (this.allowedEntityTypes != null) {
      map.put("allowed_entity_types", this.allowedEntityTypes);
    }
    if (this.registrationPolicy != null) {
      map.put("registration_policy", this.registrationPolicy.stream().map(RegistrationPolicyRule::toMap).toList());
    }
    return map;
  }

}
