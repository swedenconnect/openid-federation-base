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
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.peer.TestPeers.TestData;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.LEAF;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TA;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TYPE;

/**
 * Test cases for {@link PeerRecord} and {@link HeldTrustMark}.
 *
 * @author Martin Lindström
 */
class PeerRecordTest {

  private final TestFederation federation = TestPeers.federation();

  @Test
  void federationPeer() throws Exception {
    final ResolvedEntity resolved = TestPeers.resolveLocally(this.federation);
    final PeerRecord peer = TestPeers.valid(resolved, new TestData("data"));

    assertThat(peer.getEntityId()).isEqualTo(id(LEAF));
    assertThat(peer.getState()).isEqualTo(PeerState.VALID);
    assertThat(peer.isFederationPeer()).isTrue();
    assertThat(peer.getResolvedEntity()).isSameAs(resolved);
    assertThat(peer.getExpirationTime())
        .isEqualTo(resolved.getTrustChain().getSubjectConfiguration().getExpirationTime());
    assertThat(peer.getData()).isEqualTo(new TestData("data"));
    assertThat(peer.getData(TestData.class)).isEqualTo(new TestData("data"));
    assertThatThrownBy(() -> peer.getData(OtherData.class))
        .isInstanceOf(IllegalStateException.class).hasMessageContaining(OtherData.class.getName());
    assertThat(TestPeers.valid(resolved, null).getData(TestData.class)).isNull();
    assertThat(peer.isRetained()).isFalse();
    assertThat(peer.toString()).contains(LEAF).contains("VALID");
    assertThat(peer.getTrustMarkTypes()).containsExactlyInAnyOrder(TYPE, "https://example.com/local");
    assertThat(peer.withoutExpiredTrustMarks(NOW)).isSameAs(peer);
    assertThat(peer.withoutExpiredTrustMarks(NOW.plus(Duration.ofDays(31))).getTrustMarkTypes())
        .containsExactly("https://example.com/local");
  }

  @Test
  void heldTrustMark() {
    final TrustMarkJwt trustMark = this.federation.issueTrustMark(TA, LEAF, TYPE, Duration.ofDays(1));
    final HeldTrustMark held = TestPeers.held(trustMark, true);
    assertThat(held.getTrustMark()).isSameAs(trustMark);
    assertThat(held.getTrustMarkType()).isEqualTo(TYPE);
    assertThat(held.isFetched()).isTrue();
    assertThat(held.getStatusTime()).isNull();
    assertThat(held.withStatusTime(NOW).getStatusTime()).isEqualTo(NOW);
    assertThat(held.isExpired(NOW)).isFalse();
    assertThat(held.isExpired(NOW.plus(Duration.ofDays(1)))).isTrue();
    assertThat(held.toString()).contains(TYPE).contains("fetched");

    final HeldTrustMark withoutExp = TestPeers.held(this.federation.issueTrustMark(TA, LEAF, TYPE, null), false);
    assertThat(withoutExp.isExpired(NOW.plus(Duration.ofDays(1000)))).isFalse();
  }

  @Test
  void peersOfOtherSources() {
    final PeerRecord valid =
        PeerRecord.valid(id(LEAF), "static", TestPeers.metadata("Static"), Set.of(TYPE), null);
    assertThat(valid.getState()).isEqualTo(PeerState.VALID);
    assertThat(valid.isFederationPeer()).isFalse();
    assertThat(valid.getTrustMarkTypes()).containsExactly(TYPE);
    assertThat(valid.getAssignedTrustMarkTypes()).containsExactly(TYPE);
    assertThat(valid.getResolvedEntity()).isNull();
    assertThat(valid.getExpirationTime()).isNull();
    assertThat(valid.getRemovalTime()).isNull();
    assertThat(valid.isRemovable(NOW.plus(Duration.ofDays(1000)))).isFalse();

    final PeerRecord invalid =
        PeerRecord.invalid(id(LEAF), "static", TestPeers.metadata("Static"), Set.of(), "No redirect URIs", null);
    assertThat(invalid.getState()).isEqualTo(PeerState.INVALID);
    assertThat(invalid.getReason()).isEqualTo("No redirect URIs");
    assertThat(invalid.toString()).contains("No redirect URIs");
  }

  @Test
  void otherStates() {
    final PeerRecord notFound = TestPeers.notFound(id(LEAF), NOW.plusSeconds(300));
    assertThat(notFound.getMetadata()).isNull();
    assertThat(notFound.isRemovable(NOW)).isFalse();
    assertThat(notFound.isRemovable(NOW.plusSeconds(300))).isTrue();
    assertThat(TestPeers.rejected(id(LEAF), NOW).getReason()).isEqualTo("Not on the allow list");

    assertThatThrownBy(() -> new PeerRecord(id(LEAF), PeerState.VALID, "static", null, null, Set.of(), null,
        List.of(), Map.of(), null, null, null, null, null, null, null,
        null)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new PeerRecord(id(LEAF), PeerState.REJECTED, "static", null, null, Set.of(), null,
        List.of(), Map.of(), null, null, null, null, null, null, null,
        null)).isInstanceOf(IllegalArgumentException.class);
  }

  /**
   * Data of another class than the record holds.
   */
  private record OtherData() implements PeerData {
  }

}
