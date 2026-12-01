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
package se.swedenconnect.oidf.base.trust.registry;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.registry.TestPeers.LEAF;
import static se.swedenconnect.oidf.base.trust.registry.TestPeers.TA;
import static se.swedenconnect.oidf.base.trust.registry.TestPeers.TYPE;

/**
 * Test cases for {@link PeerRegistry}, {@link StaticPeerSource}, {@link PeerFilter} and {@link PeerValidation}.
 *
 * @author Martin Lindström
 */
class PeerRegistryTest {

  private static final String STATIC = "https://static.example.com";

  private final TestFederation federation = TestPeers.federation();

  @Test
  void sourcesInOrder() throws Exception {
    final StaticPeerSource<String> first = new StaticPeerSource<>("first",
        List.of(PeerRecord.valid(id(LEAF), "first", TestPeers.metadata("First"), Set.of(), "a")), null);
    final StaticPeerSource<String> second = new StaticPeerSource<>("second",
        List.of(PeerRecord.valid(id(LEAF), "second", TestPeers.metadata("Second"), Set.of(), "b"),
            PeerRecord.valid(id(STATIC), "second", TestPeers.metadata("Static"), Set.of(), "c")), null);
    final PeerRegistry<String> registry = new PeerRegistry<>(List.of(first, second), null, CLOCK);

    assertThat(TestPeers.nonNull(registry.get(id(LEAF))).getSource()).isEqualTo("first");
    assertThat(TestPeers.nonNull(registry.get(id(STATIC))).getSource()).isEqualTo("second");
    assertThat(registry.get(id("https://unknown.example.com"))).isNull();
    assertThat(registry.getAll()).extracting(PeerRecord::getSource).containsExactly("first", "second");
    assertThat(registry.getFederationSource()).isNull();
    assertThatThrownBy(() -> registry.resolve(id(LEAF), null)).isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> registry.updateData(id(LEAF), d -> d)).isInstanceOf(IllegalStateException.class);

    assertThatThrownBy(() -> new PeerRegistry<>(List.of(first, first), null, CLOCK))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new PeerRegistry<String>(List.of(), null, CLOCK))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void notFoundFallsThrough() throws Exception {
    final ResolvedEntity resolved = TestPeers.resolveLocally(this.federation);
    final FederationPeerSource<Void> federationSource = FederationPeerSource.<Void>builder(
            EntityType.OPENID_RELYING_PARTY, EntityTrust.of("test", this.federation.trusted(TA)),
            (subject, trustAnchor, entityType, knownPath) -> subject.equals(id(LEAF)) ? resolved : null,
            new InMemoryPeerStore<>(CLOCK))
        .clockSettings(CLOCK)
        .build();
    final StaticPeerSource<Void> configured = new StaticPeerSource<>("static",
        List.of(PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(), null)), null);
    final PeerRegistry<Void> registry = new PeerRegistry<>(List.of(federationSource, configured), null, CLOCK);

    assertThat(TestPeers.nonNull(registry.get(id(LEAF))).isFederationPeer()).isTrue();
    assertThat(TestPeers.nonNull(registry.get(id(STATIC))).getSource()).isEqualTo("static");
    assertThat(TestPeers.nonNull(registry.get(id("https://unknown.example.com"))).getState())
        .isEqualTo(PeerState.NOT_FOUND);
    assertThat(registry.getAll()).extracting(PeerRecord::getEntityId).containsExactly(id(LEAF), id(STATIC));
    assertThat(registry.getFederationSource()).isSameAs(federationSource);

    assertThatThrownBy(() -> new PeerRegistry<>(List.of(federationSource, federationSource), null, CLOCK))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void filterOnRead() throws Exception {
    final StaticPeerSource<Void> source = new StaticPeerSource<>("static",
        List.of(PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(TYPE), null),
            PeerRecord.valid(id(LEAF), "static", TestPeers.metadata("Leaf"), Set.of(), null)), null);
    final PeerRegistry<Void> registry = new PeerRegistry<>(List.of(source), PeerFilter.trustMark(TYPE), CLOCK);

    assertThat(registry.getValid(id(STATIC))).isNotNull();
    final PeerRecord<Void> rejected = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(rejected.getState()).isEqualTo(PeerState.REJECTED);
    assertThat(rejected.getReason()).contains(TYPE);
    assertThat(registry.getValid(id(LEAF))).isNull();
    assertThat(registry.getAll()).extracting(PeerRecord::getState)
        .containsExactly(PeerState.VALID, PeerState.REJECTED);
  }

  @Test
  void staticSource() {
    final PeerValidator<String> validator = (candidate, previous) -> candidate.getEntityId().equals(id(LEAF))
        ? PeerValidation.invalid("No redirect URIs", "kept", null)
        : PeerValidation.valid("checked");
    final StaticPeerSource<String> source = new StaticPeerSource<>("static",
        List.of(PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(), null),
            PeerRecord.valid(id(LEAF), "static", TestPeers.metadata("Leaf"), Set.of(TYPE), null)), validator);

    assertThat(source.getName()).isEqualTo("static");
    assertThat(TestPeers.nonNull(source.get(id(STATIC))).getData()).isEqualTo("checked");
    final PeerRecord<String> invalid = TestPeers.nonNull(source.get(id(LEAF)));
    assertThat(invalid.getState()).isEqualTo(PeerState.INVALID);
    assertThat(invalid.getReason()).isEqualTo("No redirect URIs");
    assertThat(invalid.getData()).isEqualTo("kept");
    assertThat(invalid.getAssignedTrustMarkTypes()).containsExactly(TYPE);
    assertThat(source.getAll()).hasSize(2);

    assertThatThrownBy(() -> new StaticPeerSource<>("static",
        List.of(PeerRecord.valid(id(STATIC), "other", TestPeers.metadata("Static"), Set.of(), null)), null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new StaticPeerSource<>("static",
        List.of(PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(), null),
            PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(), null)), null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new StaticPeerSource<Void>("static",
        List.of(TestPeers.notFound(id(STATIC), NOW)), null)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void filters() throws Exception {
    final PeerRecord<Void> peer = PeerRecord.valid(id(LEAF), "static", TestPeers.metadata("Leaf"), Set.of(TYPE), null);
    final PeerFilter allow = PeerFilter.allowList(List.of(id(LEAF)));
    final PeerFilter block = PeerFilter.blockList(List.of(id(LEAF)));

    assertThat(PeerFilter.acceptAll().check(peer, NOW)).isNull();
    assertThat(allow.check(peer, NOW)).isNull();
    assertThat(PeerFilter.allowList(List.of(id(STATIC))).check(peer, NOW)).isEqualTo("Not on the allow list");
    assertThat(block.check(peer, NOW)).isEqualTo("On the block list");
    assertThat(PeerFilter.allOf().check(peer, NOW)).isNull();
    assertThat(PeerFilter.allOf(allow, block).check(peer, NOW)).isEqualTo("On the block list");
    assertThat(PeerFilter.anyOf().check(peer, NOW)).isNotNull();
    assertThat(PeerFilter.anyOf(block, allow).check(peer, NOW)).isNull();
    assertThat(PeerFilter.anyOf(block, PeerFilter.trustMark("x")).check(peer, NOW))
        .contains("On the block list").contains("[x]");
    assertThat(PeerFilter.not(block, "Blocked").check(peer, NOW)).isNull();
    assertThat(PeerFilter.not(allow, "Allowed").check(peer, NOW)).isEqualTo("Allowed");
    assertThat(PeerFilter.trustMarks(List.of(List.of("x", TYPE))).check(peer, NOW)).isNull();
    assertThat(PeerFilter.trustMarks(List.of(List.of("x", TYPE), List.of("y"))).check(peer, NOW)).isNotNull();
    assertThatThrownBy(() -> PeerFilter.trustMarks(List.of(List.of()))).isInstanceOf(IllegalArgumentException.class);

    assertThat(PeerFilter.under(id(TA)).check(peer, NOW)).contains("no trust chain");
    final PeerRecord<Void> federationPeer = TestPeers.valid(TestPeers.resolveLocally(this.federation), null);
    assertThat(PeerFilter.under(id(TA)).check(federationPeer, NOW)).isNull();
    assertThat(PeerFilter.under(id("https://im.example.com")).check(federationPeer, NOW)).isNotNull();
  }

  @Test
  void validation() {
    assertThatThrownBy(() -> new PeerValidation<Void>(false, null, null, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new PeerValidation<Void>(true, "reason", null, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new PeerValidation<Void>(true, null, null, NOW))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void settings() {
    final FederationPeerSettings defaults = FederationPeerSettings.defaults();
    assertThat(defaults.getExpiryThreshold()).isZero();
    assertThat(defaults.getRetryDelay()).isEqualTo(FederationPeerSettings.DEFAULT_RETRY_DELAY);
    assertThat(defaults.isKeepUntilExpiry()).isTrue();
    assertThat(defaults.isResolveOnMiss()).isTrue();
    final FederationPeerSettings settings = FederationPeerSettings.builder()
        .notFoundTime(Duration.ofMinutes(1)).missingTrustMarkTime(Duration.ofMinutes(2))
        .retryDelay(Duration.ofSeconds(5)).build();
    assertThat(settings.getNotFoundTime()).hasMinutes(1);
    assertThat(settings.getMissingTrustMarkTime()).hasMinutes(2);
    assertThat(settings.getRetryDelay()).hasSeconds(5);
    assertThatThrownBy(() -> FederationPeerSettings.builder().expiryThreshold(Duration.ofSeconds(-1))
        .build()).isInstanceOf(IllegalArgumentException.class);
  }

}
