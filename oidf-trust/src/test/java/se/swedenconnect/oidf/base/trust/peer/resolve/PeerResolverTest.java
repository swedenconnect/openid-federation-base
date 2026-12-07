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
package se.swedenconnect.oidf.base.trust.peer.resolve;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.peer.TestPeers;
import se.swedenconnect.oidf.base.trust.resolution.EntityResolver;
import se.swedenconnect.oidf.base.trust.resolution.FederationResolverClient;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;
import se.swedenconnect.oidf.base.trust.resolution.ResolverTrustManager;

import java.util.List;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.LEAF;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.RESOLVER;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TA;

/**
 * Test cases for {@link LocalPeerResolver} and {@link ResolverPeerResolver}.
 *
 * @author Martin Lindström
 */
class PeerResolverTest {

  private static final String TA2 = "https://ta2.example.com";

  private static final String IM = "https://im.example.com";

  private static final String LEAF2 = "https://rp2.example.com";

  private static final EntityType RP = EntityType.OPENID_RELYING_PARTY;

  private final TestFederation federation = TestPeers.federation().subordinate(TA2, "https://other.example.com")
      .subordinate(TA, IM).subordinate(IM, LEAF2).entityType(LEAF2, RP.getValue());

  private final EntityTrust trust =
      EntityTrust.of("test", this.federation.trusted(TA), this.federation.trusted(TA2));

  private final LocalPeerResolver local =
      new LocalPeerResolver(new EntityResolver(this.federation, null, null, null, null, null, null, null, CLOCK),
          this.trust);

  @Test
  void localFound() throws Exception {
    final ResolvedEntity resolved = this.local.resolve(id(LEAF), id(TA), RP, null);
    assertThat(resolved).isNotNull();
    assertThat(resolved.getTrustChain().getTrustAnchor()).isEqualTo(id(TA));

    assertThat(this.local.resolve(id(LEAF2), id(TA), RP, List.of(id(TA), id(IM)))).isNotNull();
    assertThat(this.local.resolve(id(LEAF2), id(TA), RP, List.of(id(TA2)))).isNotNull();
  }

  @Test
  void localNotFound() throws Exception {
    assertThat(this.local.resolve(id("https://unknown.example.com"), id(TA), RP, null)).isNull();
    assertThat(this.local.resolve(id(LEAF), id(TA2), RP, null)).isNull();
  }

  @Test
  void localFailure() {
    this.federation.unavailable(IM);
    assertThatThrownBy(() -> this.local.resolve(id(LEAF2), id(TA), RP, null))
        .isInstanceOf(PeerResolutionException.class);
    assertThatThrownBy(() -> this.local.resolve(id(LEAF), id("https://unknown.example.com"), RP, null))
        .isInstanceOf(PeerResolutionException.class);
  }

  @Test
  void localBuildLimits() throws Exception {
    final LocalPeerResolver limited = new LocalPeerResolver(
        EntityResolver.builder(this.federation).clockSettings(CLOCK).maxRequests(1).build(), this.trust);
    assertThatThrownBy(() -> limited.resolve(id(LEAF2), id(TA), RP, null))
        .isInstanceOf(PeerResolutionException.class).hasMessageContaining("could not be found out");
    final LocalPeerResolver shortPaths = new LocalPeerResolver(
        EntityResolver.builder(this.federation).clockSettings(CLOCK).maxPathLength(0).build(), this.trust);
    assertThat(shortPaths.resolve(id(LEAF), id(TA), RP, null)).isNotNull();
    assertThat(shortPaths.resolve(id(LEAF2), id(TA), RP, null)).isNull();
  }

  @Test
  void resolver() throws Exception {
    this.federation.resolveEndpoint(RESOLVER);
    final ResolverPeerResolver resolver = new ResolverPeerResolver(new FederationResolverClient(this.federation,
        new ResolverTrustManager(this.federation, null, null, CLOCK)), id(RESOLVER), this.trust);

    assertThat(resolver.resolve(id(LEAF), id(TA), RP, null)).isNull();

    this.federation.resolveResponse(Objects.requireNonNull(
        TestPeers.resolvedByResolver(this.federation).getResolveResponse()).serialize());
    assertThat(resolver.resolve(id(LEAF), id(TA), RP, null)).isNotNull();

    this.federation.resolveResponse("not a JWT");
    assertThatThrownBy(() -> resolver.resolve(id(LEAF), id(TA), RP, null))
        .isInstanceOf(PeerResolutionException.class);

    this.federation.unavailable(RESOLVER);
    assertThatThrownBy(() -> resolver.resolve(id(LEAF), id(TA), RP, null))
        .isInstanceOf(PeerResolutionException.class);
  }

}
