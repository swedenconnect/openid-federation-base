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
package se.swedenconnect.oidf.base.trust.trustmark;

import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.TestFederation;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;

/**
 * Test cases for {@link FederationTrustMarkIssuerPolicy} and {@link TypeTrustMarkStatusPolicy}.
 *
 * @author Martin Lindström
 */
class TrustMarkPoliciesTest {

  private static final String TA = "https://ta.example.com";

  private static final String TA2 = "https://ta2.example.com";

  private static final String TMI = "https://tmi.example.com";

  private static final String LEAF = "https://rp.example.com";

  private static final String TYPE = "https://ta.example.com/tm/certified";

  private static final String OPEN_TYPE = "https://ta.example.com/tm/open";

  private final TestFederation federation = new TestFederation()
      .subordinate(TA, TMI).subordinate(TA, LEAF)
      .trustMarkIssuers(TA, TYPE, TMI).trustMarkIssuers(TA, OPEN_TYPE)
      .trustMarkIssuers(TA2, "https://ta.example.com/tm/unlisted", TMI);

  @Test
  void federationIssuerPolicy() throws Exception {
    final EntityConfigurationJwt ta = this.federation.entityConfiguration(id(TA), null);
    final EntityConfigurationJwt ta2 = this.federation.entityConfiguration(id(TA2), null);
    final FederationTrustMarkIssuerPolicy policy = new FederationTrustMarkIssuerPolicy();

    assertThat(policy.isAccepted(this.trustMark(TMI, TYPE), ta, ta)).isTrue();
    assertThat(policy.isAccepted(this.trustMark("https://other.example.com", TYPE), ta, ta)).isFalse();
    assertThat(policy.isAccepted(this.trustMark("https://other.example.com", OPEN_TYPE), ta, ta)).isTrue();
    assertThat(policy.isAccepted(this.trustMark(TA, "https://ta.example.com/tm/own"), ta, ta)).isTrue();
    assertThat(policy.isAccepted(this.trustMark(TMI, "https://ta.example.com/tm/unlisted"), ta, ta2)).isFalse();
    assertThat(policy.isAccepted(this.trustMark(TMI, TYPE), ta2, ta)).isFalse();

    final FederationTrustMarkIssuerPolicy additional = new FederationTrustMarkIssuerPolicy(
        Map.of("https://ta.example.com/tm/unlisted", List.of(id(TMI))));
    assertThat(additional.isAccepted(this.trustMark(TMI, "https://ta.example.com/tm/unlisted"), ta, ta)).isTrue();
  }

  @Test
  void typeStatusPolicy() {
    final TrustMarkJwt withoutExp = this.federation.issueTrustMark(TMI, LEAF, TYPE, null);
    final TrustMarkJwt otherWithExp = this.federation.issueTrustMark(TMI, LEAF, OPEN_TYPE, Duration.ofDays(30));
    final TrustMarkJwt otherWithoutExp = this.federation.issueTrustMark(TMI, LEAF, OPEN_TYPE, null);

    final TypeTrustMarkStatusPolicy policy = TypeTrustMarkStatusPolicy.builder()
        .check(TYPE, Duration.ofHours(1)).build();
    assertThat(policy.getMaxStatusAge(withoutExp)).isEqualTo(Duration.ofHours(1));
    assertThat(policy.getMaxStatusAge(otherWithExp)).isEqualTo(LifetimeTrustMarkStatusPolicy.DEFAULT_MAX_STATUS_AGE);
    assertThat(policy.getMaxStatusAge(otherWithoutExp)).isEqualTo(LifetimeTrustMarkStatusPolicy.DEFAULT_MAX_STATUS_AGE);

    final TypeTrustMarkStatusPolicy changed = TypeTrustMarkStatusPolicy.builder()
        .check(TYPE, Duration.ofHours(1)).noCheck(TYPE).otherTypes(trustMark -> Duration.ZERO).build();
    assertThat(changed.getMaxStatusAge(withoutExp)).isNull();
    assertThat(changed.getMaxStatusAge(otherWithExp)).isEqualTo(Duration.ZERO);

    assertThatThrownBy(() -> TypeTrustMarkStatusPolicy.builder().check(TYPE, Duration.ofHours(-1)))
        .isInstanceOf(IllegalArgumentException.class);

    final TypeTrustMarkStatusPolicy constructed =
        new TypeTrustMarkStatusPolicy(Map.of(TYPE, Duration.ofHours(1)), Set.of(OPEN_TYPE), null);
    assertThat(constructed.getMaxStatusAge(withoutExp)).isEqualTo(Duration.ofHours(1));
    assertThat(constructed.getMaxStatusAge(otherWithoutExp)).isNull();
    assertThatThrownBy(() -> new TypeTrustMarkStatusPolicy(Map.of(TYPE, Duration.ofHours(-1)), Set.of(), null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new TypeTrustMarkStatusPolicy(Map.of(TYPE, Duration.ZERO), Set.of(TYPE), null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("both");
  }

  private TrustMarkJwt trustMark(final String issuer, final String type) {
    return this.federation.issueTrustMark(issuer, LEAF, type, Duration.ofDays(30));
  }

}
