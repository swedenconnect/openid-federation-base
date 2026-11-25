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
package se.swedenconnect.oidf.base.trust.validation;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.ids;

/**
 * Test cases for {@link ConstraintsCheck}.
 *
 * @author Martin Lindström
 */
class ConstraintsCheckTest {

  /** Leaf, I1, I2, TA, as in OpenID Federation 1.0, Section 6.2.1. */
  private static final List<EntityID> PATH =
      ids("https://le.example.com", "https://i1.example.com", "https://i2.example.com", "https://ta.example.com");

  @Test
  void maxPathLength() {
    assertThat(check(null, null, maxPath(2))).isNull();
    assertThat(check(null, maxPath(1), maxPath(2))).isNull();
    assertThat(check(maxPath(0), null, null)).isNull();
    assertThat(check(null, null, maxPath(1))).contains("https://ta.example.com").contains("max_path_length 1");
    assertThat(check(null, maxPath(0), null)).contains("https://i2.example.com");
  }

  @Test
  void namingConstraints() {
    assertThat(check(null, null, naming(List.of(".example.com"), null))).isNull();
    assertThat(check(null, null, naming(List.of(".EXAMPLE.com"), null))).isNull();
    assertThat(check(null, null, naming(List.of(".example.org"), null))).contains("not permitted");
    assertThat(check(null, null, naming(List.of("le.example.com"), null))).contains("i1.example.com");
    assertThat(check(naming(List.of("le.example.com"), null), null, null)).isNull();
    assertThat(check(null, null, naming(List.of(".example.com"), List.of("i1.example.com")))).contains("excluded");
    assertThat(check(null, null, naming(List.of(), null))).contains("not permitted");
    assertThat(check(null, null, naming(null, List.of(".le.example.com")))).isNull();
  }

  @Test
  void domainItselfDoesNotMatchLeadingPeriod() {
    assertThat(ConstraintsCheck.check(ids("https://example.com", "https://ta.example.com"),
        List.of(naming(List.of(".example.com"), null)))).contains("not permitted");
  }

  @Test
  void wrongNumberOfConstraints() {
    assertThatThrownBy(() -> ConstraintsCheck.check(PATH, List.of())).isInstanceOf(IllegalArgumentException.class);
  }

  private static String check(final TrustChainConstraints i1, final TrustChainConstraints i2,
      final TrustChainConstraints ta) {
    return ConstraintsCheck.check(PATH, Arrays.asList(i1, i2, ta));
  }

  private static TrustChainConstraints maxPath(final int length) {
    return new TrustChainConstraints(length, null, null, null);
  }

  private static TrustChainConstraints naming(final List<String> permitted, final List<String> excluded) {
    return new TrustChainConstraints(null, permitted, excluded, null);
  }

}
