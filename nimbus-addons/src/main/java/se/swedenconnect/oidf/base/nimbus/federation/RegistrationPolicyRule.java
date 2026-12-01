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

import java.net.URI;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A rule of the {@code registration_policy} constraint (OpenID Federation Registration Policy 1.0, Section 3). The
 * rule applies to a Subordinate Statement whose subject has one of the Entity Types, or to every Subordinate
 * Statement if no Entity Types are given. It is satisfied if the statement's {@code registration_policy} claim holds
 * at least one of the policies.
 *
 * @param policy the registration policies, at least one
 * @param entityTypes the Entity Types that the rule applies to, at least one, or {@code null} for all
 * @author Martin Lindström
 */
public record RegistrationPolicyRule(@NonNull List<URI> policy, @Nullable List<String> entityTypes) {

  /**
   * Constructor.
   *
   * @param policy the registration policies, at least one
   * @param entityTypes the Entity Types that the rule applies to, at least one, or {@code null} for all
   * @throws IllegalArgumentException if {@code policy} is empty, or {@code entityTypes} is empty
   */
  public RegistrationPolicyRule {
    policy = List.copyOf(Objects.requireNonNull(policy, "policy must not be null"));
    if (policy.isEmpty()) {
      throw new IllegalArgumentException("policy must not be empty");
    }
    if (entityTypes != null) {
      entityTypes = List.copyOf(entityTypes);
      if (entityTypes.isEmpty()) {
        throw new IllegalArgumentException("entity_types must not be empty");
      }
    }
  }

  /**
   * Tells whether the rule applies to the subject of a Subordinate Statement.
   *
   * @param subjectEntityTypes the Entity Types of the subject
   * @return whether the rule has no Entity Types, or the subject has one of them
   */
  public boolean appliesTo(final @NonNull Collection<String> subjectEntityTypes) {
    return this.entityTypes == null || this.entityTypes.stream().anyMatch(subjectEntityTypes::contains);
  }

  /**
   * Tells whether the {@code registration_policy} claim of a Subordinate Statement satisfies the rule.
   *
   * @param registrationPolicy the claim, or {@code null} if the statement has none
   * @return whether the claim holds at least one of the policies of the rule
   */
  public boolean isSatisfiedBy(final @Nullable List<URI> registrationPolicy) {
    return registrationPolicy != null && this.policy.stream().anyMatch(registrationPolicy::contains);
  }

  /**
   * Parses a rule.
   *
   * @param rule the rule as JSON
   * @return the rule
   * @throws ParseException if the rule is not valid
   */
  static @NonNull RegistrationPolicyRule parse(final @NonNull Map<String, Object> rule) throws ParseException {
    final List<URI> policy = ClaimsValidation.toUris(rule.get("policy"), "policy");
    if (policy == null || policy.isEmpty()) {
      throw new ParseException("A registration_policy rule must have a non-empty policy");
    }
    final List<String> entityTypes = ClaimsValidation.optionalStrings(rule, "entity_types");
    if (entityTypes != null && entityTypes.isEmpty()) {
      throw new ParseException("The entity_types of a registration_policy rule must not be empty");
    }
    return new RegistrationPolicyRule(policy, entityTypes);
  }

  /**
   * Gives the rule as JSON.
   *
   * @return the rule
   */
  @NonNull Map<String, Object> toMap() {
    final Map<String, Object> map = new LinkedHashMap<>();
    if (this.entityTypes != null) {
      map.put("entity_types", this.entityTypes);
    }
    map.put("policy", this.policy.stream().map(URI::toString).toList());
    return map;
  }

}
