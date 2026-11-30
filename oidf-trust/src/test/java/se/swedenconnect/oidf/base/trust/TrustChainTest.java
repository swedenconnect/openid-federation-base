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
package se.swedenconnect.oidf.base.trust;

import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;

/**
 * Test cases for {@link TrustChain}.
 *
 * @author Martin Lindström
 */
class TrustChainTest {

  private static final String TA = "https://ta.example.com";

  private static final String IM = "https://im.example.com";

  private static final String LEAF = "https://rp.example.com";

  private final TestFederation federation = new TestFederation().subordinate(TA, IM).subordinate(IM, LEAF);

  @Test
  void chain() throws Exception {
    final EntityConfigurationJwt leaf = this.federation.entityConfiguration(id(LEAF), null);
    final EntityConfigurationJwt ta = this.federation.entityConfiguration(id(TA), null);
    final SubordinateStatementJwt aboutLeaf = this.federation.fetch(id(IM), id(LEAF));
    final SubordinateStatementJwt aboutIm = this.federation.fetch(id(TA), id(IM));

    final TrustChain chain = new TrustChain(leaf, List.of(aboutLeaf, aboutIm), ta);
    assertThat(chain.getStatements()).containsExactly(leaf, aboutLeaf, aboutIm, ta);
    assertThat(chain.getLength()).isEqualTo(4);
    assertThat(chain.getIntermediates()).containsExactly(id(IM));
    assertThat(chain.getExpirationTime()).isEqualTo(TestFederation.NOW.plus(Duration.ofDays(7)));
    assertThat(chain.toString()).isEqualTo("TrustChain[%s, %s, %s]".formatted(LEAF, IM, TA));

    assertThatThrownBy(() -> new TrustChain(leaf, List.of(aboutIm, aboutLeaf), ta))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new TrustChain(leaf, List.of(aboutLeaf), ta))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Trust Anchor");
    assertThatThrownBy(() -> new TrustChain(leaf, List.of(), ta)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void trustAnchorAsSubject() throws Exception {
    final EntityConfigurationJwt ta = this.federation.entityConfiguration(id(TA), null);
    final TrustChain chain = new TrustChain(ta, List.of(), ta);
    assertThat(chain.getStatements()).containsExactly(ta);
    assertThat(chain.getLength()).isEqualTo(1);
    assertThat(chain.getSubject()).isEqualTo(chain.getTrustAnchor());
    assertThat(chain.toString()).isEqualTo("TrustChain[%s]".formatted(TA));
  }

  @Test
  void fromStatements() throws Exception {
    final EntityConfigurationJwt leaf = this.federation.entityConfiguration(id(LEAF), null);
    final EntityConfigurationJwt ta = this.federation.entityConfiguration(id(TA), null);
    final SubordinateStatementJwt aboutLeaf = this.federation.fetch(id(IM), id(LEAF));
    final SubordinateStatementJwt aboutIm = this.federation.fetch(id(TA), id(IM));

    assertThat(TrustChain.of(List.of(leaf, aboutLeaf, aboutIm, ta)).getStatements())
        .containsExactly(leaf, aboutLeaf, aboutIm, ta);
    assertThat(TrustChain.of(List.of(ta)).getStatements()).containsExactly(ta);

    assertThatThrownBy(() -> TrustChain.of(List.of())).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> TrustChain.of(List.of(aboutLeaf, aboutIm, ta)))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Entity Configuration");
    assertThatThrownBy(() -> TrustChain.of(List.of(leaf, aboutLeaf, aboutIm)))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Entity Configuration");
    assertThatThrownBy(() -> TrustChain.of(List.of(leaf, aboutLeaf, leaf, ta)))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Subordinate Statements");
    assertThatThrownBy(() -> TrustChain.of(List.of(leaf, aboutIm, ta))).isInstanceOf(IllegalArgumentException.class);
  }

}
