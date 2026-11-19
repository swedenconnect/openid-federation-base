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

import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.operations.EssentialOperation;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link NullableValueOperation}.
 *
 * @author Martin Lindström
 */
class NullableValueOperationTest {

  @Test
  void acceptsAllJsonTypes() throws Exception {
    for (final Object config : List.of("x", 17L, 1.5, true, List.of("a", "b"), List.of(1L, 2L),
        Map.of("k", "v"))) {
      final NullableValueOperation op = operation(config);
      assertThat(op.getValue()).isEqualTo(config);
      assertThat(op.apply("other")).isEqualTo(config);
      assertThat(op.toJSONObjectEntry().getKey()).isEqualTo("value");
      assertThat(op.toJSONObjectEntry().getValue()).isEqualTo(config);
    }
  }

  @Test
  void nullRemovesParameter() throws Exception {
    final NullableValueOperation op = operation(null);
    assertThat(op.getValue()).isNull();
    assertThat(op.apply("present")).isNull();
    assertThat(op.apply(null)).isNull();
    assertThat(op.toJSONObjectEntry().getValue()).isNull();
  }

  @Test
  void configuredListCannotBeChangedFromOutside() throws Exception {
    final List<Object> config = new ArrayList<>(List.of("a"));
    final NullableValueOperation op = operation(config);
    config.add("b");
    assertThat(op.getValue()).isEqualTo(List.of("a"));

    @SuppressWarnings("unchecked") final List<Object> applied = (List<Object>) op.apply(null);
    applied.add("c");
    assertThat(op.getValue()).isEqualTo(List.of("a"));
  }

  @Test
  void mergeOfEqualValues() throws Exception {
    assertThat(((NullableValueOperation) operation("x").merge(operation("x"))).getValue()).isEqualTo("x");
    assertThat(((NullableValueOperation) operation(null).merge(operation(null))).getValue()).isNull();
    assertThat(((NullableValueOperation) operation(1L).merge(operation(1.0))).getValue()).isEqualTo(1L);
    assertThat(((NullableValueOperation) operation(List.of(1L, 2L)).merge(operation(List.of(1, 2)))).getValue())
        .isEqualTo(List.of(1L, 2L));
  }

  @Test
  void mergeOfDifferentValuesFails() throws Exception {
    assertThatThrownBy(() -> operation("x").merge(operation("y"))).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> operation(null).merge(operation("y"))).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> operation(List.of("a", "b")).merge(operation(List.of("b", "a"))))
        .isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void mergeWithOtherOperationFails() throws Exception {
    assertThatThrownBy(() -> operation("x").merge(new EssentialOperation()))
        .isInstanceOf(PolicyViolationException.class);
  }

  private static NullableValueOperation operation(final Object config) throws Exception {
    final NullableValueOperation op = new NullableValueOperation();
    op.parseConfiguration(config);
    return op;
  }

}
