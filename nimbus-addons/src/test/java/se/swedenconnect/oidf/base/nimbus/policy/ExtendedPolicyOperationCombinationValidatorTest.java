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

import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.MetadataPolicy;
import com.nimbusds.openid.connect.sdk.federation.policy.MetadataPolicyEntry;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyOperation;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link ExtendedPolicyOperationCombinationValidator}. The allowed combinations are those of OpenID
 * Federation 1.0, Section 6.1.3.1.
 *
 * @author Martin Lindström
 */
class ExtendedPolicyOperationCombinationValidatorTest {

  private final ExtendedPolicyOperationCombinationValidator validator =
      new ExtendedPolicyOperationCombinationValidator();

  @ParameterizedTest
  @ValueSource(strings = {
      """
          { "value": ["a", "b"], "add": ["a"] }""",
      """
          { "value": "x", "default": "y" }""",
      """
          { "value": "x", "one_of": ["x", "y"] }""",
      """
          { "value": true, "one_of": [true] }""",
      """
          { "value": 2, "one_of": [1, 2.0] }""",
      """
          { "value": ["a"], "subset_of": ["a", "b"] }""",
      """
          { "value": ["a", "b"], "superset_of": ["a"] }""",
      """
          { "value": "x", "essential": true }""",
      """
          { "value": null, "essential": false }""",
      """
          { "value": null, "one_of": ["x"] }""",
      """
          { "value": null, "subset_of": ["a"], "superset_of": ["a"] }""",
      """
          { "one_of": ["a"], "default": "b", "essential": true }""",
      """
          { "default": ["c"], "subset_of": ["a"], "superset_of": ["a"] }""",
      """
          { "add": ["a"], "subset_of": ["a", "b"], "superset_of": ["b"] }""",
      """
          { "subset_of": ["a", "b"], "superset_of": ["a", "b"] }""",
      """
          { "add": ["a"], "default": ["b"], "superset_of": ["c"], "essential": true }""",
      """
          { "value": [1, 2], "add": [2.0], "subset_of": [1, 2, 3], "superset_of": [1] }""",
      """
          { "add": [{ "k": 1 }], "subset_of": [{ "k": 1.0 }, "a"] }"""
  })
  void allowedCombinations(final String entry) throws Exception {
    assertThat(parse(entry).getPolicyOperations()).hasSize(JSONObjectUtils.parse(entry).size());
  }

  @ParameterizedTest
  @ValueSource(strings = {
      """
          { "value": ["a"], "add": ["b"] }""",
      """
          { "value": null, "add": ["a"] }""",
      """
          { "value": null, "default": "x" }""",
      """
          { "value": "z", "one_of": ["x", "y"] }""",
      """
          { "value": false, "one_of": [true] }""",
      """
          { "value": ["c"], "subset_of": ["a"] }""",
      """
          { "value": ["a"], "superset_of": ["a", "b"] }""",
      """
          { "value": null, "essential": true }""",
      """
          { "one_of": ["a"], "add": ["a"] }""",
      """
          { "one_of": ["a"], "subset_of": ["a"] }""",
      """
          { "one_of": ["a"], "superset_of": ["a"] }""",
      """
          { "add": ["c"], "subset_of": ["a", "b"] }""",
      """
          { "subset_of": ["a"], "superset_of": ["a", "b"] }""",
      """
          { "value": [1, 4], "subset_of": [1, 2, 3] }""",
      """
          { "add": [{ "k": 2 }], "subset_of": [{ "k": 1 }] }"""
  })
  void notAllowedCombinations(final String entry) {
    assertThatThrownBy(() -> parse(entry)).isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void operationsAreReturnedAsGiven() throws Exception {
    final MetadataPolicyEntry entry = parse("""
        { "essential": true, "one_of": ["a"], "value": "a" }""");
    final List<PolicyOperation> validated = this.validator.validate(entry.getPolicyOperations());
    assertThat(validated).containsExactlyElementsOf(entry.getPolicyOperations());
  }

  @Test
  void combinedPoliciesAreValidated() throws Exception {
    final MetadataPolicy superior = policy("""
        { "subject_type": { "value": "public" } }""");
    final MetadataPolicy subordinate = policy("""
        { "subject_type": { "one_of": ["pairwise"] } }""");
    assertThatThrownBy(() -> MetadataPolicy.combine(List.of(superior, subordinate), this.validator))
        .isInstanceOf(PolicyViolationException.class);
  }

  private MetadataPolicyEntry parse(final String entry) throws Exception {
    return MetadataPolicyEntry.parse("parameter", JSONObjectUtils.parse(entry),
        new ExtendedPolicyOperationFactory(), this.validator);
  }

  private MetadataPolicy policy(final String json) throws Exception {
    return MetadataPolicy.parse(JSONObjectUtils.parse(json), new ExtendedPolicyOperationFactory(), this.validator);
  }

}
