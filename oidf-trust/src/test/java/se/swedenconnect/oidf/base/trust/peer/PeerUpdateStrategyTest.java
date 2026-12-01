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
package se.swedenconnect.oidf.base.trust.peer;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.LEAF;

/**
 * Test cases for {@link PeerUpdateStrategy}.
 *
 * @author Martin Lindström
 */
class PeerUpdateStrategyTest {

  @Test
  void updateStrategies() throws Exception {
    final PeerRecord<Void> peer = TestPeers.valid(TestPeers.resolveLocally(TestPeers.federation()), null);
    final PeerUpdateStrategy half = PeerUpdateStrategy.defaultStrategy();
    assertThat(half.isDue(peer, NOW.plus(Duration.ofHours(83)))).isFalse();
    assertThat(half.isDue(peer, NOW.plus(Duration.ofHours(84)))).isTrue();
    assertThat(PeerUpdateStrategy.lifetimeFactor(1).isDue(peer, NOW)).isTrue();
    assertThat(PeerUpdateStrategy.interval(Duration.ofHours(1)).isDue(peer, NOW.plusSeconds(3599))).isFalse();
    assertThat(PeerUpdateStrategy.interval(Duration.ofHours(1)).isDue(peer, NOW.plusSeconds(3600))).isTrue();

    final PeerRecord<Void> configured =
        PeerRecord.valid(id(LEAF), "static", TestPeers.metadata("Leaf"), Set.of(), null);
    assertThat(half.isDue(configured, NOW)).isFalse();
    assertThat(PeerUpdateStrategy.interval(Duration.ofHours(1)).isDue(configured, NOW)).isTrue();

    assertThatThrownBy(() -> PeerUpdateStrategy.lifetimeFactor(0)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PeerUpdateStrategy.lifetimeFactor(1.5)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PeerUpdateStrategy.interval(Duration.ofSeconds(-1)))
        .isInstanceOf(IllegalArgumentException.class);
  }

}
