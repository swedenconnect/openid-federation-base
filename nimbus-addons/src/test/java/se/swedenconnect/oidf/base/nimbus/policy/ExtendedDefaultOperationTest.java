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
 * Test cases for {@link ExtendedDefaultOperation}.
 *
 * @author Martin Lindström
 */
class ExtendedDefaultOperationTest {

  @Test
  void acceptsStringsNumbersBooleansAndArrays() throws Exception {
    for (final Object config : List.of("x", 17L, 1.5, false, List.of("a"), List.of(1L, 2L))) {
      final ExtendedDefaultOperation op = operation(config);
      assertThat(op.getValue()).isEqualTo(config);
      assertThat(op.apply(null)).isEqualTo(config);
      assertThat(op.apply("present")).isEqualTo("present");
      assertThat(op.toJSONObjectEntry().getKey()).isEqualTo("default");
      assertThat(op.toJSONObjectEntry().getValue()).isEqualTo(config);
    }
  }

  @Test
  void invalidConfiguration() {
    assertThatThrownBy(() -> operation(null)).isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> operation(Map.of("k", "v"))).isInstanceOf(ParseException.class);
  }

  @Test
  void mergeOfEqualValues() throws Exception {
    assertThat(((ExtendedDefaultOperation) operation(1L).merge(operation(1.0))).getValue()).isEqualTo(1L);
    assertThat(((ExtendedDefaultOperation) operation(List.of("a")).merge(operation(List.of("a")))).getValue())
        .isEqualTo(List.of("a"));
  }

  @Test
  void mergeOfDifferentValuesFails() throws Exception {
    assertThatThrownBy(() -> operation("x").merge(operation("y"))).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> operation("x").merge(new EssentialOperation()))
        .isInstanceOf(PolicyViolationException.class);
  }

  private static ExtendedDefaultOperation operation(final Object config) throws Exception {
    final ExtendedDefaultOperation op = new ExtendedDefaultOperation();
    op.parseConfiguration(config);
    return op;
  }

}
