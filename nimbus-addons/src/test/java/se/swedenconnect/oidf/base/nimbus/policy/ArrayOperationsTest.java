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
 * Test cases for {@link ExtendedAddOperation}, {@link ExtendedSubsetOfOperation} and
 * {@link ExtendedSupersetOfOperation}.
 *
 * @author Martin Lindström
 */
class ArrayOperationsTest {

  @Test
  void configurationOfStringsNumbersAndObjects() throws Exception {
    final List<Object> config = List.of("a", 1L, Map.of("k", "v"));
    for (final AbstractArrayOperation op : List.of(
        new ExtendedAddOperation(), new ExtendedSubsetOfOperation(), new ExtendedSupersetOfOperation())) {
      op.parseConfiguration(config);
      assertThat(op.getValues()).isEqualTo(config);
      assertThat(op.toJSONObjectEntry().getKey()).isEqualTo(op.getOperationName().getValue());
      assertThat(op.toJSONObjectEntry().getValue()).isEqualTo(config);
    }
  }

  @Test
  void invalidConfiguration() {
    for (final AbstractArrayOperation op : List.of(
        new ExtendedAddOperation(), new ExtendedSubsetOfOperation(), new ExtendedSupersetOfOperation())) {
      assertThatThrownBy(() -> op.parseConfiguration("a")).isInstanceOf(ParseException.class);
      assertThatThrownBy(() -> op.parseConfiguration(null)).isInstanceOf(ParseException.class);
      assertThatThrownBy(() -> op.parseConfiguration(List.of(true))).isInstanceOf(ParseException.class);
      assertThatThrownBy(() -> op.parseConfiguration(List.of(List.of("a")))).isInstanceOf(ParseException.class);
    }
  }

  @Test
  void nonArrayParameterFails() throws Exception {
    for (final AbstractArrayOperation op : List.of(
        operation(new ExtendedAddOperation(), List.of("a")),
        operation(new ExtendedSubsetOfOperation(), List.of("a")),
        operation(new ExtendedSupersetOfOperation(), List.of("a")))) {
      assertThatThrownBy(() -> op.apply("a")).isInstanceOf(PolicyViolationException.class);
    }
  }

  @Test
  void add() throws Exception {
    final ExtendedAddOperation op = operation(new ExtendedAddOperation(), List.of("b", 2L, Map.of("k", 1L)));
    assertThat(op.apply(List.of("a", "b", 2.0))).isEqualTo(List.of("a", "b", 2.0, Map.of("k", 1L)));
    assertThat(op.apply(List.of(Map.of("k", 1)))).isEqualTo(List.of(Map.of("k", 1), "b", 2L));
    assertThat(op.apply(null)).isEqualTo(List.of("b", 2L, Map.of("k", 1L)));
  }

  @Test
  void addMergeGivesUnion() throws Exception {
    final ExtendedAddOperation merged = (ExtendedAddOperation) operation(new ExtendedAddOperation(), List.of("a", 1L))
        .merge(operation(new ExtendedAddOperation(), List.of(1.0, "b")));
    assertThat(merged.getValues()).containsExactly("a", 1L, "b");
  }

  @Test
  void subsetOf() throws Exception {
    final ExtendedSubsetOfOperation op = operation(new ExtendedSubsetOfOperation(), List.of("a", "b", "c", 1L));
    assertThat(op.apply(List.of("c", "x", "a", 1.0))).isEqualTo(List.of("c", "a", 1.0));
    assertThat(op.apply(List.of("d", "e"))).isEqualTo(List.of());
    assertThat(op.apply(null)).isNull();
  }

  @Test
  void subsetOfMergeGivesIntersection() throws Exception {
    final ExtendedSubsetOfOperation op = operation(new ExtendedSubsetOfOperation(), List.of("a", "b", 1L));
    assertThat(((ExtendedSubsetOfOperation) op.merge(operation(new ExtendedSubsetOfOperation(), List.of("b", 1))))
        .getValues()).containsExactly("b", 1L);
    assertThat(((ExtendedSubsetOfOperation) op.merge(operation(new ExtendedSubsetOfOperation(), List.of("x"))))
        .getValues()).isEmpty();
  }

  @Test
  void supersetOf() throws Exception {
    final ExtendedSupersetOfOperation op = operation(new ExtendedSupersetOfOperation(), List.of("a", 1L));
    assertThat(op.apply(List.of("b", 1, "a"))).isEqualTo(List.of("b", 1, "a"));
    assertThatThrownBy(() -> op.apply(List.of("a"))).isInstanceOf(PolicyViolationException.class);
    assertThat(op.apply(null)).isNull();
  }

  @Test
  void supersetOfMergeGivesUnion() throws Exception {
    final ExtendedSupersetOfOperation merged = (ExtendedSupersetOfOperation) operation(
        new ExtendedSupersetOfOperation(), List.of("a")).merge(
        operation(new ExtendedSupersetOfOperation(), List.of("b", "a")));
    assertThat(merged.getValues()).containsExactly("a", "b");
  }

  @Test
  void mergeWithOtherOperationFails() throws Exception {
    final EssentialOperation essential = new EssentialOperation();
    assertThatThrownBy(() -> operation(new ExtendedAddOperation(), List.of("a")).merge(essential))
        .isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> operation(new ExtendedSubsetOfOperation(), List.of("a")).merge(essential))
        .isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> operation(new ExtendedSupersetOfOperation(), List.of("a")).merge(essential))
        .isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> operation(new ExtendedAddOperation(), List.of("a"))
        .merge(operation(new ExtendedSupersetOfOperation(), List.of("a"))))
        .isInstanceOf(PolicyViolationException.class);
  }

  private static <T extends AbstractArrayOperation> T operation(final T op, final Object config) throws Exception {
    op.parseConfiguration(config);
    return op;
  }

}
