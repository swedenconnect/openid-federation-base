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
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.operations.EssentialOperation;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link ExtendedOneOfOperation}.
 *
 * @author Martin Lindström
 */
class ExtendedOneOfOperationTest {

  @Test
  void acceptsStrings() throws Exception {
    final ExtendedOneOfOperation op = operation(List.of("public", "pairwise"));
    assertThat(op.getValues()).containsExactly("public", "pairwise");
    assertThat(op.apply("pairwise")).isEqualTo("pairwise");
    assertThatThrownBy(() -> op.apply("other")).isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void acceptsBooleans() throws Exception {
    final ExtendedOneOfOperation op = operation(List.of(true));
    assertThat(op.apply(true)).isEqualTo(true);
    assertThatThrownBy(() -> op.apply(false)).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> op.apply("true")).isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void acceptsNumbersOfAnyJavaType() throws Exception {
    final ExtendedOneOfOperation op = operation(List.of(1L, 2.5));
    assertThat(op.apply(1)).isEqualTo(1);
    assertThat(op.apply(1.0)).isEqualTo(1.0);
    assertThat(op.apply(2.5)).isEqualTo(2.5);
    assertThatThrownBy(() -> op.apply(3L)).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> op.apply("1")).isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void absentParameterIsAccepted() throws Exception {
    assertThat(operation(List.of("a")).apply(null)).isNull();
  }

  @Test
  void arrayOrObjectParameterFails() throws Exception {
    final ExtendedOneOfOperation op = operation(List.of("a"));
    assertThatThrownBy(() -> op.apply(List.of("a"))).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> op.apply(Map.of("a", "b"))).isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void invalidConfigurationFails() {
    assertThatThrownBy(() -> operation("a")).isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> operation(null)).isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> operation(List.of(Map.of("a", 1)))).isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> operation(List.of(List.of("a")))).isInstanceOf(ParseException.class);
  }

  @Test
  void toJsonObjectEntry() throws Exception {
    final ExtendedOneOfOperation op = operation(List.of("a", true, 1L));
    assertThat(op.toJSONObjectEntry().getKey()).isEqualTo("one_of");
    assertThat(op.toJSONObjectEntry().getValue()).isEqualTo(List.of("a", true, 1L));
  }

  @Test
  void mergeGivesIntersection() throws Exception {
    final ExtendedOneOfOperation merged = (ExtendedOneOfOperation) operation(List.of(true, false, 1L, "x"))
        .merge(operation(List.of(1.0, true, "y")));
    assertThat(merged.getValues()).containsExactly(true, 1L);
  }

  @Test
  void mergeWithEmptyIntersectionFails() throws Exception {
    assertThatThrownBy(() -> operation(List.of(true)).merge(operation(List.of("x"))))
        .isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void mergeWithOtherOperationFails() throws Exception {
    assertThatThrownBy(() -> operation(List.of("a")).merge(new EssentialOperation()))
        .isInstanceOf(PolicyViolationException.class);
  }

  private static ExtendedOneOfOperation operation(final Object config) throws Exception {
    final ExtendedOneOfOperation op = new ExtendedOneOfOperation();
    op.parseConfiguration(config);
    return op;
  }

}
