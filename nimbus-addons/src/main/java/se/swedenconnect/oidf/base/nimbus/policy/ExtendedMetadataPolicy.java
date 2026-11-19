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
package se.swedenconnect.oidf.base.nimbus.policy;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.policy.MetadataPolicy;
import com.nimbusds.openid.connect.sdk.federation.policy.language.OperationName;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Parses and applies the metadata policy for one entity type with the extended operators of this package
 * ({@link ExtendedPolicyOperationFactory} and {@link ExtendedPolicyOperationCombinationValidator}).
 * <p>
 * Operators that are not understood are ignored, unless they are listed in {@code metadata_policy_crit}, in which case
 * the policy cannot be used (OpenID Federation 1.0, Section 6.1.3.2). The Nimbus SDK's own
 * {@link MetadataPolicy#parse(JSONObject)} instead fails on every operator it does not understand.
 * </p>
 * <p>
 * The {@code scope} parameter, a string of space-separated values, is handled as an array of strings by the operators,
 * and the result is joined to a string again (OpenID Federation 1.0, Section 6.1.3.1.8). The Nimbus SDK does not do
 * this, so {@code scope} policies must be parsed and applied with this class, not with
 * {@link MetadataPolicy#apply(JSONObject)}.
 * </p>
 *
 * @author Martin Lindström
 */
public final class ExtendedMetadataPolicy {

  /** The scope metadata parameter. */
  private static final String SCOPE = "scope";

  /** Logger instance. */
  private static final Logger log = LoggerFactory.getLogger(ExtendedMetadataPolicy.class);

  /** The factory used to find out whether an operator is understood. */
  private static final ExtendedPolicyOperationFactory FACTORY = new ExtendedPolicyOperationFactory();

  // Hidden
  private ExtendedMetadataPolicy() {
  }

  /**
   * Parses the metadata policy for one entity type, when there is no {@code metadata_policy_crit}.
   *
   * @param policy the policy, with metadata parameter names as keys and the operators for each parameter as values
   * @return the metadata policy
   * @throws ParseException if the policy cannot be parsed
   * @throws PolicyViolationException if the operators of a parameter cannot be combined
   */
  public static @NonNull MetadataPolicy parse(final @NonNull Map<String, Object> policy)
      throws ParseException, PolicyViolationException {
    return parse(policy, List.of());
  }

  /**
   * Parses the metadata policy for one entity type.
   *
   * @param policy the policy, with metadata parameter names as keys and the operators for each parameter as values
   * @param metadataPolicyCrit the operators of the {@code metadata_policy_crit} claim, which must be understood
   * @return the metadata policy
   * @throws ParseException if the policy cannot be parsed
   * @throws PolicyViolationException if an operator listed in {@code metadata_policy_crit} is not understood, or if
   *     the operators of a parameter cannot be combined
   */
  public static @NonNull MetadataPolicy parse(
      final @NonNull Map<String, Object> policy, final @NonNull Collection<String> metadataPolicyCrit)
      throws ParseException, PolicyViolationException {

    final JSONObject understood = new JSONObject();
    for (final Map.Entry<String, Object> parameter : policy.entrySet()) {
      if (!(parameter.getValue() instanceof final Map<?, ?> operators)) {
        throw new ParseException("The policy for '%s' must be a JSON object".formatted(parameter.getKey()));
      }
      final JSONObject entry = new JSONObject();
      for (final Map.Entry<?, ?> operator : operators.entrySet()) {
        final String name = String.valueOf(operator.getKey());
        if (FACTORY.createForName(new OperationName(name)) != null) {
          entry.put(name, SCOPE.equals(parameter.getKey()) && operator.getValue() instanceof final String scope
              ? splitScope(scope)
              : operator.getValue());
        }
        else if (metadataPolicyCrit.contains(name)) {
          throw new PolicyViolationException(
              "Policy operator '%s' is listed in metadata_policy_crit but is not supported".formatted(name));
        }
        else {
          log.debug("Ignoring unsupported policy operator '{}' for '{}'", name, parameter.getKey());
        }
      }
      if (!entry.isEmpty()) {
        understood.put(parameter.getKey(), entry);
      }
    }
    return MetadataPolicy.parse(understood, FACTORY, new ExtendedPolicyOperationCombinationValidator());
  }

  /**
   * Applies a metadata policy to the metadata of one entity type, as {@link MetadataPolicy#apply(JSONObject)} does,
   * but with {@code scope} handled as an array of strings.
   *
   * @param policy the policy, parsed by this class or combined from such policies
   * @param metadata the metadata
   * @return the resulting metadata
   * @throws PolicyViolationException if the metadata does not comply with the policy
   */
  public static @NonNull Map<String, Object> apply(
      final @NonNull MetadataPolicy policy, final @NonNull Map<String, Object> metadata)
      throws PolicyViolationException {
    final JSONObject input = new JSONObject(metadata);
    final boolean scopePolicy = policy.getEntry(SCOPE) != null;
    if (scopePolicy && input.get(SCOPE) instanceof final String scope) {
      input.put(SCOPE, splitScope(scope));
    }
    final JSONObject result = policy.apply(input);
    if (scopePolicy && result.get(SCOPE) instanceof final List<?> scopes
        && scopes.stream().allMatch(String.class::isInstance)) {
      result.put(SCOPE, String.join(" ", scopes.stream().map(String.class::cast).toList()));
    }
    return result;
  }

  /**
   * Splits a scope string into its values.
   *
   * @param scope the scope string
   * @return the scope values
   */
  private static @NonNull List<String> splitScope(final @NonNull String scope) {
    return Arrays.stream(scope.split(" "))
        .filter(value -> !value.isEmpty())
        .toList();
  }

}
