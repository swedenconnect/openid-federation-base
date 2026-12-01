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
package se.swedenconnect.oidf.base.trust.peer.discovery;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.SubordinateListingFilter;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.peer.TestPeers;

import java.net.URI;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.LEAF;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.RESOLVER;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TA;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TYPE;

/**
 * Test cases for the discoveries.
 *
 * @author Martin Lindström
 */
class PeerDiscoveryTest {

  private static final String IM = "https://im.example.com";

  private static final String LEAF2 = "https://rp2.example.com";

  private final TestFederation federation = TestPeers.federation().subordinate(TA, IM).subordinate(IM, LEAF2);

  @Test
  void listing() {
    final PeerDiscoveryResult oneLevel =
        new ListingPeerDiscovery(this.federation, id(TA), null, null, null, null, null).discover();
    assertThat(oneLevel.getEntityIds()).containsExactlyInAnyOrder(id(RESOLVER), id(LEAF), id(IM));
    assertThat(oneLevel.isComplete()).isTrue();

    final PeerDiscoveryResult recursive =
        new ListingPeerDiscovery(this.federation, id(TA), null, null, 1, null, null).discover();
    assertThat(recursive.getEntityIds()).containsExactlyInAnyOrder(id(RESOLVER), id(LEAF), id(IM), id(LEAF2));
    assertThat(recursive.isComplete()).isTrue();
  }

  @Test
  void listingLimits() {
    final PeerDiscoveryResult requests =
        new ListingPeerDiscovery(this.federation, id(TA), null, null, 1, null, 2).discover();
    assertThat(requests.getEntityIds()).doesNotContain(id(LEAF2));
    assertThat(requests.isComplete()).isFalse();

    final PeerDiscoveryResult entities =
        new ListingPeerDiscovery(this.federation, id(TA), null, null, null, 2, null).discover();
    assertThat(entities.getEntityIds()).hasSize(2);
    assertThat(entities.isComplete()).isFalse();

    assertThatThrownBy(() -> new ListingPeerDiscovery(this.federation, id(TA), null, null, -1, null, null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void listingFailures() {
    this.federation.noIntermediateFilter(TA);
    final PeerDiscoveryResult noFilter =
        new ListingPeerDiscovery(this.federation, id(TA), null, null, 1, null, null).discover();
    assertThat(noFilter.getEntityIds()).containsExactlyInAnyOrder(id(RESOLVER), id(LEAF), id(IM), id(LEAF2));
    assertThat(noFilter.isComplete()).isTrue();

    this.federation.unavailable(TA);
    final PeerDiscoveryResult down =
        new ListingPeerDiscovery(this.federation, id(TA), null, null, null, null, null).discover();
    assertThat(down.getEntityIds()).isEmpty();
    assertThat(down.isComplete()).isFalse();

    final PeerDiscoveryResult noEndpoint =
        new ListingPeerDiscovery(this.federation, id(LEAF), null, null, null, null, null).discover();
    assertThat(noEndpoint.isComplete()).isFalse();
  }

  @Test
  void intermediatesNotKnown() {
    this.federation.unknownIntermediates(TA);
    final PeerDiscoveryResult result = new ListingPeerDiscovery(this.federation, id(TA), null,
        SubordinateListingFilter.of(EntityType.OPENID_RELYING_PARTY), 1, null, null).discover();
    assertThat(result.getEntityIds()).containsExactlyInAnyOrder(id(RESOLVER), id(LEAF), id(IM), id(LEAF2));
    assertThat(result.isComplete()).isTrue();
    assertThat(this.federation.calls()).contains("list-intermediates " + TA, "list " + IM)
        .doesNotContain("list " + LEAF, "list " + RESOLVER);
  }

  @Test
  void entityTypeFilterNotSupported() {
    this.federation.noEntityTypeFilter(TA);
    final PeerDiscoveryResult result = new ListingPeerDiscovery(this.federation, id(TA), null,
        SubordinateListingFilter.of(EntityType.OPENID_RELYING_PARTY), null, null, null).discover();
    assertThat(result.getEntityIds()).containsExactlyInAnyOrder(id(RESOLVER), id(LEAF), id(IM));
    assertThat(result.isComplete()).isTrue();
  }

  @Test
  void explicitEndpoint() {
    final PeerDiscoveryResult result = new ListingPeerDiscovery(this.federation, id(TA),
        URI.create(TA + "/list"), null, null, null, null).discover();
    assertThat(result.getEntityIds()).containsExactlyInAnyOrder(id(RESOLVER), id(LEAF), id(IM));
    assertThat(this.federation.calls()).containsExactly("list " + TA);
  }

  @Test
  void trustMarked() throws Exception {
    final FederationClient client = mock(FederationClient.class);
    when(client.trustMarkedListing(id(TA), TYPE, null)).thenReturn(List.of(id(LEAF), id(RESOLVER)));
    final PeerDiscoveryResult result = new TrustMarkedPeerDiscovery(client, id(TA), TYPE, null).discover();
    assertThat(result.getEntityIds()).containsExactlyInAnyOrder(id(LEAF), id(RESOLVER));
    assertThat(result.isComplete()).isTrue();

    when(client.entityConfiguration(id(LEAF))).thenReturn(this.federation.entityConfiguration(id(LEAF), null));
    when(client.entityConfiguration(id(RESOLVER)))
        .thenReturn(this.federation.entityConfiguration(id(RESOLVER), null));
    final PeerDiscoveryResult relyingParties =
        new TrustMarkedPeerDiscovery(client, id(TA), TYPE, EntityType.OPENID_RELYING_PARTY).discover();
    assertThat(relyingParties.getEntityIds()).containsExactly(id(LEAF));
    assertThat(relyingParties.isComplete()).isTrue();

    when(client.entityConfiguration(id(RESOLVER)))
        .thenThrow(new FederationFetchException(FetchError.connectionError("down")));
    final PeerDiscoveryResult partial =
        new TrustMarkedPeerDiscovery(client, id(TA), TYPE, EntityType.OPENID_RELYING_PARTY).discover();
    assertThat(partial.getEntityIds()).containsExactly(id(LEAF));
    assertThat(partial.isComplete()).isFalse();

    when(client.trustMarkedListing(id(TA), TYPE, null))
        .thenThrow(new FederationFetchException(FetchError.connectionError("down")));
    assertThat(new TrustMarkedPeerDiscovery(client, id(TA), TYPE, null).discover().isComplete()).isFalse();

    assertThat(PeerDiscovery.of(List.of(id(LEAF))).discover().getEntityIds()).containsExactly(id(LEAF));
  }

}
