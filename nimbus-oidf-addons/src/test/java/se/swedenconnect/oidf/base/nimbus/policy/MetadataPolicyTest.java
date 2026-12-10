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
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link MetadataPolicy}.
 *
 * @author Martin Lindström
 */
class MetadataPolicyTest {

  private static final String POLICY = """
      {
        "subject_type": { "one_of": ["public"], "regexp": "^p" },
        "contacts": { "regexp": ".*" }
      }""";

  @Test
  void createsOperatorsOfThisPackage() throws Exception {
    final MetadataPolicy policy = MetadataPolicy.parse(JSONObjectUtils.parse("""
        {
          "a": { "value": null },
          "b": { "add": [1] },
          "c": { "default": 2 },
          "d": { "one_of": [true] },
          "e": { "subset_of": [1, 2], "superset_of": [1] }
        }"""));
    assertThat(policy.getEntry("a").getPolicyOperations()).hasOnlyElementsOfType(ValueOperation.class);
    assertThat(policy.getEntry("b").getPolicyOperations()).hasOnlyElementsOfType(AddOperation.class);
    assertThat(policy.getEntry("c").getPolicyOperations()).hasOnlyElementsOfType(DefaultOperation.class);
    assertThat(policy.getEntry("d").getPolicyOperations()).hasOnlyElementsOfType(OneOfOperation.class);
    assertThat(policy.getEntry("e").getPolicyOperations())
        .hasExactlyElementsOfTypes(SubsetOfOperation.class, SupersetOfOperation.class);
  }

  @Test
  void unknownOperatorsAreIgnored() throws Exception {
    final MetadataPolicy policy = MetadataPolicy.parse(JSONObjectUtils.parse(POLICY), List.of("other"));
    assertThat(policy.getEntry("subject_type").getPolicyOperations())
        .hasOnlyElementsOfType(OneOfOperation.class);
    assertThat(policy.getEntry("contacts")).isNull();
  }

  @Test
  void parseOfJsonObjectAndStringUsesOperatorsOfThisPackage() throws Exception {
    for (final MetadataPolicy policy : List.of(MetadataPolicy.parse(JSONObjectUtils.parse(POLICY)),
        MetadataPolicy.parse(POLICY))) {
      assertThat(policy.getEntry("subject_type").getPolicyOperations())
          .hasOnlyElementsOfType(OneOfOperation.class);
      assertThat(policy.getEntry("contacts")).isNull();
    }
  }

  @Test
  void combinedPolicyHandlesScope() throws Exception {
    final MetadataPolicy combined = MetadataPolicy.combine(List.of(
        MetadataPolicy.parse("""
            { "scope": { "subset_of": ["openid", "profile", "email"] } }"""),
        MetadataPolicy.parse("""
            { "scope": { "superset_of": ["openid"] } }""")));
    assertThat(combined.apply(Map.of("scope", "openid phone email"))).isEqualTo(Map.of("scope", "openid email"));
  }

  @Test
  void unknownCriticalOperatorFails() {
    assertThatThrownBy(() -> MetadataPolicy.parse(JSONObjectUtils.parse(POLICY), List.of("regexp")))
        .isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void entryThatIsNotAnObjectFails() {
    assertThatThrownBy(() -> MetadataPolicy.parse(Map.of("subject_type", "public")))
        .isInstanceOf(ParseException.class);
  }

  @Test
  void scopeIsHandledAsArray() throws Exception {
    final MetadataPolicy policy = MetadataPolicy.parse(JSONObjectUtils.parse("""
        { "scope": { "subset_of": ["openid", "profile", "email"], "superset_of": ["openid"] } }"""));
    assertThat(policy.apply(JSONObjectUtils.parse("""
        { "scope": "openid  phone email" }"""))).isEqualTo(Map.of("scope", "openid email"));
    assertThatThrownBy(() -> policy.apply(JSONObjectUtils.parse("""
        { "scope": "profile email" }"""))).isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void scopeStringInPolicyIsSplit() throws Exception {
    final MetadataPolicy policy = MetadataPolicy.parse(JSONObjectUtils.parse("""
        { "scope": { "default": "openid profile", "add": "email" } }"""));
    assertThat(policy.getEntry("scope").toJSONObject().get("default")).isEqualTo(List.of("openid", "profile"));
    // add is applied before default, so an absent scope is set to the add values and default has no effect
    assertThat(policy.apply(Map.of())).isEqualTo(Map.of("scope", "email"));
    assertThat(policy.apply(Map.of("scope", "openid")))
        .isEqualTo(Map.of("scope", "openid email"));
  }

  @Test
  void scopeIsRemovedByNullValue() throws Exception {
    final MetadataPolicy policy = MetadataPolicy.parse(JSONObjectUtils.parse("""
        { "scope": { "value": null } }"""));
    assertThat(policy.apply(Map.of("scope", "openid", "a", "b"))).isEqualTo(Map.of("a", "b"));
  }

  @Test
  void scopeWithoutPolicyIsKept() throws Exception {
    final MetadataPolicy policy = MetadataPolicy.parse(JSONObjectUtils.parse("""
        { "a": { "value": "c" } }"""));
    assertThat(policy.apply(Map.of("scope", "openid profile")))
        .isEqualTo(Map.of("scope", "openid profile", "a", "c"));
  }

  @Test
  void invalidCombinationFails() {
    assertThatThrownBy(() -> MetadataPolicy.parse(JSONObjectUtils.parse("""
        { "subject_type": { "one_of": ["public"], "value": "pairwise" } }""")))
        .isInstanceOf(PolicyViolationException.class);
  }

}
