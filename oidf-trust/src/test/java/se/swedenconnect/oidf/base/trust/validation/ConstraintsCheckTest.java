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
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.RegistrationPolicyRule;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.TrustChain;

import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.TestFederation.ids;

/**
 * Test cases for {@link ConstraintsCheck}.
 *
 * @author Martin Lindström
 */
class ConstraintsCheckTest {

  private static final String LE = "https://le.example.com";

  private static final String I1 = "https://i1.example.com";

  private static final String I2 = "https://i2.example.com";

  private static final String TA = "https://ta.example.com";

  private static final String DEFAULT = "https://example.com/policy/default";

  private static final String RP = "https://example.com/policy/rp";

  private static final String OTHER = "https://example.com/policy/other";

  /** Leaf, I1, I2, TA, as in OpenID Federation 1.0, Section 6.2.1. */
  private static final List<EntityID> PATH = ids(LE, I1, I2, TA);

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
  void domainItselfDoesNotMatchLeadingPeriod() throws Exception {
    final TestFederation federation =
        new TestFederation().subordinate(TA, "https://example.com", naming(List.of(".example.com"), null));
    assertThat(ConstraintsCheck.check(ids("https://example.com", TA),
        List.of(federation.fetch(id(TA), id("https://example.com"))), Set.of())).contains("not permitted");
  }

  @Test
  void wrongNumberOfStatements() {
    assertThatThrownBy(() -> ConstraintsCheck.check(PATH, List.of(), null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void registrationPolicyWithoutEntityTypes() throws Exception {
    final TrustChainConstraints rule = registrationPolicy(rule(null, DEFAULT));
    assertThat(check(federation(null, null, rule).registrationPolicy(TA, I2, DEFAULT)
        .registrationPolicy(I2, I1, DEFAULT, OTHER).registrationPolicy(I1, LE, DEFAULT), Set.of())).isNull();
    assertThat(check(federation(null, null, rule).registrationPolicy(TA, I2, DEFAULT)
        .registrationPolicy(I2, I1, OTHER).registrationPolicy(I1, LE, DEFAULT), Set.of()))
        .contains("from https://i2.example.com about https://i1.example.com").contains(TA);
    assertThat(check(federation(null, null, rule).registrationPolicy(TA, I2, DEFAULT)
        .registrationPolicy(I2, I1, DEFAULT), Set.of())).contains("about https://le.example.com");
  }

  @Test
  void registrationPolicyAppliesToTheStatementThatHoldsItAndBelow() throws Exception {
    final TrustChainConstraints rule = registrationPolicy(rule(null, DEFAULT));
    assertThat(check(federation(null, rule, null).registrationPolicy(I2, I1, DEFAULT)
        .registrationPolicy(I1, LE, DEFAULT), Set.of())).isNull();
    assertThat(check(federation(null, rule, null).registrationPolicy(I1, LE, DEFAULT), Set.of()))
        .contains("about https://i1.example.com");
  }

  @Test
  void registrationPolicyWithEntityTypes() throws Exception {
    final TrustChainConstraints rules = registrationPolicy(rule(List.of("openid_relying_party"), RP),
        rule(List.of("federation_entity"), DEFAULT));
    assertThat(check(federation(null, null, rules).registrationPolicy(TA, I2, DEFAULT)
        .registrationPolicy(I2, I1, DEFAULT).registrationPolicy(I1, LE, RP), Set.of("openid_relying_party")))
        .isNull();
    assertThat(check(federation(null, null, rules).registrationPolicy(TA, I2, DEFAULT)
        .registrationPolicy(I2, I1, DEFAULT).registrationPolicy(I1, LE, DEFAULT), Set.of("openid_relying_party")))
        .contains(RP);
    assertThat(check(federation(null, null, rules).registrationPolicy(TA, I2, DEFAULT)
        .registrationPolicy(I2, I1, DEFAULT).registrationPolicy(I1, LE, RP),
        Set.of("openid_relying_party", "federation_entity"))).contains(DEFAULT);
    assertThat(check(federation(null, null, rules).registrationPolicy(TA, I2, DEFAULT)
        .registrationPolicy(I2, I1, DEFAULT), Set.of("openid_provider"))).isNull();
    assertThat(check(federation(null, null, rules).registrationPolicy(TA, I2, DEFAULT)
        .registrationPolicy(I1, LE, RP), Set.of("openid_relying_party"))).contains("about https://i1.example.com");
  }

  @Test
  void subjectIsSkippedWhenItsEntityTypesAreNotKnown() throws Exception {
    final TrustChainConstraints rule = registrationPolicy(rule(null, DEFAULT));
    assertThat(check(federation(null, null, rule).registrationPolicy(TA, I2, DEFAULT)
        .registrationPolicy(I2, I1, DEFAULT), null)).isNull();
    final TestFederation federation = federation(null, null, rule).registrationPolicy(TA, I2, DEFAULT);
    final List<SubordinateStatementJwt> statements = new ArrayList<>();
    statements.add(null);
    statements.add(null);
    statements.add(federation.fetch(id(TA), id(I2)));
    assertThat(ConstraintsCheck.check(PATH, statements, Set.of())).isNull();
  }

  @Test
  void trustChain() throws Exception {
    final TestFederation federation = new TestFederation()
        .subordinate(TA, LE, registrationPolicy(rule(List.of("openid_relying_party"), RP)))
        .entityType(LE, "openid_relying_party");
    final TrustChain chain = new TrustChain(federation.entityConfiguration(id(LE), null),
        List.of(federation.fetch(id(TA), id(LE))), federation.entityConfiguration(id(TA), null));
    assertThat(ConstraintsCheck.check(chain)).contains(RP);

    federation.registrationPolicy(TA, LE, RP);
    final TrustChain withPolicy = new TrustChain(federation.entityConfiguration(id(LE), null),
        List.of(federation.fetch(id(TA), id(LE))), federation.entityConfiguration(id(TA), null));
    assertThat(ConstraintsCheck.check(withPolicy)).isNull();
  }

  private static String check(final TrustChainConstraints i1, final TrustChainConstraints i2,
      final TrustChainConstraints ta) {
    try {
      return check(federation(i1, i2, ta), Set.of());
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static String check(final TestFederation federation, final Set<String> subjectEntityTypes)
      throws Exception {
    return ConstraintsCheck.check(PATH, Arrays.asList(federation.fetch(id(I1), id(LE)),
        federation.fetch(id(I2), id(I1)), federation.fetch(id(TA), id(I2))), subjectEntityTypes);
  }

  private static TestFederation federation(final TrustChainConstraints i1, final TrustChainConstraints i2,
      final TrustChainConstraints ta) {
    return new TestFederation().subordinate(TA, I2, ta).subordinate(I2, I1, i2).subordinate(I1, LE, i1);
  }

  private static RegistrationPolicyRule rule(final List<String> entityTypes, final String... policies) {
    return new RegistrationPolicyRule(Arrays.stream(policies).map(URI::create).toList(), entityTypes);
  }

  private static TrustChainConstraints registrationPolicy(final RegistrationPolicyRule... rules) {
    return new TrustChainConstraints(null, null, null, null, List.of(rules));
  }

  private static TrustChainConstraints maxPath(final int length) {
    return new TrustChainConstraints(length, null, null, null);
  }

  private static TrustChainConstraints naming(final List<String> permitted, final List<String> excluded) {
    return new TrustChainConstraints(null, permitted, excluded, null);
  }

}
