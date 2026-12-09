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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.EventRecorder;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.event.PeerAddedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerEvent;
import se.swedenconnect.oidf.base.trust.event.PeerInvalidEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRemovedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRetainedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerTrustMarkInactiveEvent;
import se.swedenconnect.oidf.base.trust.event.PeerUpdatedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerValidAgainEvent;
import se.swedenconnect.oidf.base.trust.peer.discovery.ListingPeerDiscovery;
import se.swedenconnect.oidf.base.trust.peer.discovery.PeerDiscovery;
import se.swedenconnect.oidf.base.trust.peer.discovery.PeerDiscoveryResult;
import se.swedenconnect.oidf.base.trust.peer.resolve.LocalPeerResolver;
import se.swedenconnect.oidf.base.trust.peer.store.InMemoryPeerStore;
import se.swedenconnect.oidf.base.trust.peer.store.PeerJobLock;
import se.swedenconnect.oidf.base.trust.resolution.EntityResolver;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkCollector;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.LEAF;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.RESOLVER;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TA;

/**
 * Test cases for {@link FederationPeerJobs}.
 *
 * @author Martin Lindström
 */
class FederationPeerJobsTest {

  private static final String LEAF2 = "https://rp2.example.com";

  private static final String UNKNOWN = "https://unknown.example.com";

  private static final String OTHER_TYPE = "https://ta.example.com/tm/other";

  private static final Duration HALF_LIFETIME = Duration.ofHours(84);

  private final TestPeers.MovableClock clock = new TestPeers.MovableClock();

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final AtomicReference<String> clientName = new AtomicReference<>();

  private final EventRecorder recorder = new EventRecorder();

  private TestFederation federation;

  private InMemoryPeerStore store;

  private FederationPeerSource source;

  @BeforeEach
  void setUp() {
    this.federation = TestPeers.federation().subordinate(TA, LEAF2).entityType(LEAF2, "openid_relying_party")
        .statusEndpoint(TA);
    final EntityTrust trust = EntityTrust.of("test", this.federation.trusted(TA));
    this.store = new InMemoryPeerStore(this.clockSettings);
    this.source = FederationPeerSource.builder(EntityType.OPENID_RELYING_PARTY, trust,
            new LocalPeerResolver(
                new EntityResolver(this.federation, null, null, null, null, null, null, null, CLOCK), trust),
            TestJwksFetcher.noKeys(), this.store)
        .trustMarkCollector(new TrustMarkCollector(this.federation, new TrustChainValidator(CLOCK), null, null, null,
            this.clockSettings))
        .plugin((entityId, resolved, current) -> this.clientName.get() == null ? current : new PeerChanges(
            ResolvedMetadata.of(Map.of("openid_relying_party", Map.of("client_name", this.clientName.get()))),
            current.trustMarkTypes()))
        .listeners(this.recorder.listeners())
        .clockSettings(this.clockSettings)
        .build();
  }

  @Test
  void renew() throws Exception {
    this.source.get(id(LEAF));
    this.source.get(id(UNKNOWN));
    final FederationPeerJobs jobs = this.jobs(null);
    assertThat(jobs.getLatestRuns()).isEmpty();

    final PeerJobResult first = jobs.renew();
    assertThat(jobs.getLatestRuns()).containsOnlyKeys(FederationPeerJobs.RENEWAL);
    assertThat(jobs.getLatestRuns().get(FederationPeerJobs.RENEWAL).result()).isSameAs(first);
    assertThat(jobs.getLatestRuns().get(FederationPeerJobs.RENEWAL).time()).isEqualTo(NOW);
    assertThat(first.isRun()).isTrue();
    assertThat(first.getJob()).isEqualTo(FederationPeerJobs.RENEWAL);
    assertThat(first.isComplete()).isTrue();
    assertThat(first.getProcessed()).isEqualTo(2);
    assertThat(first.getChanged()).isZero();
    assertThat(first.toString()).contains(FederationPeerJobs.RENEWAL);

    this.clock.advance(HALF_LIFETIME);
    final PeerJobResult second = jobs.renew();
    assertThat(second.getChanged()).isEqualTo(1);
    assertThat(second.getRemoved()).isEqualTo(1);
    assertThat(TestPeers.nonNull(this.store.get(id(LEAF))).getResolvedAt()).isEqualTo(NOW.plus(HALF_LIFETIME));

    this.clock.advance(Duration.ofHours(1));
    this.federation.unavailable(LEAF);
    final PeerJobResult third = jobs.renew();
    assertThat(third.getFailed()).isEqualTo(1);
    assertThat(TestPeers.nonNull(this.store.get(id(LEAF))).getResolvedAt()).isEqualTo(NOW.plus(HALF_LIFETIME));
  }

  @Test
  void intervalStrategy() throws Exception {
    this.source.get(id(LEAF));
    final FederationPeerJobs jobs = new FederationPeerJobs(this.source,
        PeerUpdateStrategy.interval(Duration.ofHours(1)), null, null, null, this.clockSettings);
    assertThat(jobs.renew().getChanged()).isZero();
    this.clock.advance(Duration.ofHours(1));
    assertThat(jobs.renew().getChanged()).isEqualTo(1);
  }

  @Test
  void lockHeldByAnotherNode() {
    final FederationPeerJobs jobs = this.jobs(null);
    final PeerJobLock.Lease lease =
        this.store.getJobLock().tryAcquire(FederationPeerJobs.RENEWAL, Duration.ofMinutes(1));
    assertThat(lease).isNotNull();
    final PeerJobResult result = jobs.renew();
    assertThat(result.isRun()).isFalse();
    assertThat(result.isComplete()).isFalse();
    assertThat(jobs.getLatestRuns()).isEmpty();
    lease.close();
    assertThat(jobs.renew().isRun()).isTrue();
  }

  @Test
  void discover() {
    final FederationPeerJobs listing = this.jobs(List.of(
        new ListingPeerDiscovery(this.federation, id(TA), null, null, null, null, null)));
    final PeerJobResult result = listing.discover();
    assertThat(result.isComplete()).isTrue();
    assertThat(result.getProcessed()).isEqualTo(3);
    assertThat(result.getChanged()).isEqualTo(3);
    assertThat(TestPeers.nonNull(this.store.get(id(RESOLVER))).getState()).isEqualTo(PeerState.REJECTED);
    assertThat(TestPeers.nonNull(this.store.get(id(LEAF2))).getState()).isEqualTo(PeerState.VALID);
    assertThat(listing.discover().getChanged()).isZero();
  }

  @Test
  void unlistedPeerIsResolvedAgain() throws Exception {
    this.source.get(id(LEAF2));
    final FederationPeerJobs jobs = this.jobs(List.of(PeerDiscovery.of(List.of(id(LEAF)))));
    final PeerJobResult result = jobs.discover();
    assertThat(result.getChanged()).isEqualTo(2);
    assertThat(result.isComplete()).isTrue();

    final FederationPeerJobs incomplete = this.jobs(List.of(PeerDiscovery.of(List.of(id(LEAF))),
        () -> new PeerDiscoveryResult(Set.of(), false)));
    final PeerJobResult partial = incomplete.discover();
    assertThat(partial.getChanged()).isZero();
    assertThat(partial.isComplete()).isFalse();
  }

  @Test
  void trustMarkStatus() throws Exception {
    this.source.get(id(LEAF));
    final FederationPeerJobs jobs = this.jobs(null);

    final PeerJobResult first = jobs.checkTrustMarkStatus();
    assertThat(first.getProcessed()).isEqualTo(1);
    assertThat(first.getChanged()).isZero();
    assertThat(TestPeers.nonNull(this.store.get(id(LEAF))).getTrustMarks().getFirst().getStatusTime())
        .isEqualTo(NOW);
    final long statusCalls = this.federation.calls().stream().filter(c -> c.startsWith("status")).count();
    jobs.checkTrustMarkStatus();
    assertThat(this.federation.calls()).filteredOn(c -> c.startsWith("status")).hasSize((int) statusCalls);

    this.clock.advance(Duration.ofDays(1));
    this.federation.statusIssuedAt(NOW.plus(Duration.ofDays(1)));
    this.federation.statusUnavailable(TA);
    assertThat(jobs.checkTrustMarkStatus().getFailed()).isEqualTo(1);
    assertThat(TestPeers.nonNull(this.store.get(id(LEAF))).getTrustMarks()).hasSize(1);

  }

  @Test
  void revokedTrustMarkIsRemoved() throws Exception {
    final PeerRecord peer = TestPeers.nonNull(this.source.get(id(LEAF)));
    this.federation.status(peer.getTrustMarks().getFirst().getTrustMark(), "revoked");
    final PeerJobResult result = this.jobs(null).checkTrustMarkStatus();
    assertThat(result.getChanged()).isEqualTo(1);
    assertThat(TestPeers.nonNull(this.store.get(id(LEAF))).getTrustMarks()).isEmpty();
    assertThat(this.recorder.of(PeerTrustMarkInactiveEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(PeerTrustMarkInactiveEvent.NAME);
      assertThat(e.getEntityId()).isEqualTo(id(LEAF));
      assertThat(e.getEntityType()).isEqualTo(EntityType.OPENID_RELYING_PARTY);
      assertThat(e.getStatus()).isEqualTo("revoked");
      assertThat(e.getTrustMark().serialize()).isEqualTo(peer.getTrustMarks().getFirst().getTrustMark().serialize());
    });
    assertThat(this.recorder.of(PeerUpdatedEvent.class)).singleElement()
        .satisfies(e -> assertThat(e.getChanges()).containsExactly(PeerUpdatedEvent.Change.TRUST_MARKS));

    final FederationPeerSource withoutCollector = FederationPeerSource.builder(
        EntityType.OPENID_RELYING_PARTY, EntityTrust.of("test", this.federation.trusted(TA)),
        (subject, trustAnchor, entityType, knownPath) -> null, TestJwksFetcher.noKeys(), this.store).build();
    assertThatThrownBy(() -> new FederationPeerJobs(withoutCollector, null, null, null, null, null)
        .checkTrustMarkStatus()).isInstanceOf(IllegalStateException.class);
  }

  @Test
  void fetchedTrustMarkIsRenewed() throws Exception {
    this.federation.trustMarkIssuers(TA, OTHER_TYPE, TA).trustMarkEndpoint(TA);
    this.federation.issueTrustMarkAtIssuer(TA, LEAF, OTHER_TYPE, Duration.ofDays(2));
    this.source.get(id(LEAF));
    this.source.requestTrustMark(id(LEAF), OTHER_TYPE);
    final FederationPeerJobs jobs = this.jobs(null);

    assertThat(jobs.renew().getChanged()).isZero();
    assertThat(this.federation.calls()).filteredOn(c -> c.startsWith("trust-mark")).hasSize(1);

    this.clock.advance(Duration.ofDays(1));
    this.federation.clock(ClockSettings.defaults().withClock(this.clock));
    this.federation.issueTrustMarkAtIssuer(TA, LEAF, OTHER_TYPE, Duration.ofDays(2));
    this.federation.clock(CLOCK);
    final PeerJobResult renewed = jobs.renew();
    assertThat(renewed.getChanged()).isEqualTo(1);
    assertThat(renewed.getFailed()).isZero();
    final HeldTrustMark held = this.fetched();
    assertThat(held.getTrustMark().getIssueTime()).isEqualTo(NOW.plus(Duration.ofDays(1)));

    this.clock.advance(Duration.ofDays(1));
    this.federation.unavailable(TA);
    assertThat(jobs.renew().getFailed()).isEqualTo(1);
    assertThat(this.fetched().getTrustMark().serialize()).isEqualTo(held.getTrustMark().serialize());
  }

  @Test
  void applyPlugins() throws Exception {
    this.source.get(id(LEAF));
    this.source.get(id(UNKNOWN));
    this.clientName.set("Renamed");
    final PeerJobResult result = this.jobs(null).applyPlugins();
    assertThat(result.getProcessed()).isEqualTo(2);
    assertThat(result.getChanged()).isEqualTo(1);
    final PeerRecord peer = TestPeers.nonNull(this.store.get(id(LEAF)));
    assertThat(Objects.requireNonNull(peer.getMetadata()).getMetadata(EntityType.OPENID_RELYING_PARTY))
        .containsEntry("client_name", "Renamed");
    assertThat(peer.getResolvedAt()).isEqualTo(NOW);
    assertThatThrownBy(() -> new FederationPeerJobs(this.source, null, null, null, Duration.ZERO, null))
        .isInstanceOf(IllegalArgumentException.class);

    assertThat(this.recorder.of(PeerAddedEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(PeerAddedEvent.NAME);
      assertThat(e.getEntityId()).isEqualTo(id(LEAF));
      assertThat(e.getRecord().getState()).isEqualTo(PeerState.VALID);
      assertThat(e.toString()).contains(LEAF);
    });
    assertThat(this.recorder.of(PeerUpdatedEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(PeerUpdatedEvent.NAME);
      assertThat(e.getChanges()).containsExactly(PeerUpdatedEvent.Change.METADATA);
    });
    this.jobs(null).applyPlugins();
    assertThat(this.recorder.of(PeerUpdatedEvent.class)).hasSize(1);
  }

  @Test
  void peerLifecycle() throws Exception {
    final AtomicBoolean accept = new AtomicBoolean();
    final AtomicBoolean known = new AtomicBoolean(true);
    final ResolvedEntity resolved = TestPeers.resolveLocally(this.federation);
    final EventRecorder events = new EventRecorder();
    final InMemoryPeerStore peers = new InMemoryPeerStore(this.clockSettings);
    final FederationPeerSource lifecycle = FederationPeerSource.builder(EntityType.OPENID_RELYING_PARTY,
            EntityTrust.of("test", this.federation.trusted(TA)),
            (subject, trustAnchor, entityType, knownPath) -> known.get() ? resolved : null,
            TestJwksFetcher.noKeys(), peers)
        .validator((candidate, previous) -> accept.get()
            ? PeerValidation.valid(null)
            : PeerValidation.invalid("Not yet", null, null))
        .listeners(events.listeners())
        .clockSettings(this.clockSettings)
        .build();

    lifecycle.get(id(LEAF));
    accept.set(true);
    lifecycle.resolve(id(LEAF), null);
    known.set(false);
    lifecycle.resolve(id(LEAF), null);
    lifecycle.resolve(id(LEAF), null);
    this.clock.advance(Duration.between(NOW,
        resolved.getTrustChain().getSubjectConfiguration().getExpirationTime()));
    new FederationPeerJobs(lifecycle, null, null, null, null, this.clockSettings).renew();

    assertThat(events.of(PeerEvent.class)).extracting(PeerEvent::getName).containsExactly(PeerInvalidEvent.NAME,
        PeerValidAgainEvent.NAME, PeerRetainedEvent.NAME, PeerRemovedEvent.NAME);
    assertThat(events.of(PeerInvalidEvent.class).getFirst().getReason()).isEqualTo("Not yet");
    assertThat(events.of(PeerInvalidEvent.class).getFirst().getErrorCode()).isEqualTo(ErrorCodes.GENERAL);
    assertThat(events.of(PeerRemovedEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getReason()).isEqualTo("Expired");
      assertThat(e.getRecord().isRetained()).isTrue();
    });
  }

  @Test
  void peerNotKnownIsRemoved() throws Exception {
    final AtomicBoolean known = new AtomicBoolean(true);
    final ResolvedEntity resolved = TestPeers.resolveLocally(this.federation);
    final EventRecorder events = new EventRecorder();
    final FederationPeerSource source = FederationPeerSource.builder(EntityType.OPENID_RELYING_PARTY,
            EntityTrust.of("test", this.federation.trusted(TA)),
            (subject, trustAnchor, entityType, knownPath) -> known.get() ? resolved : null,
            TestJwksFetcher.noKeys(), new InMemoryPeerStore(this.clockSettings))
        .settings(FederationPeerSettings.builder().keepUntilExpiry(false).build())
        .listeners(events.listeners())
        .clockSettings(this.clockSettings)
        .build();
    source.get(id(LEAF));
    known.set(false);
    source.resolve(id(LEAF), null);
    assertThat(events.of(PeerRemovedEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(PeerRemovedEvent.NAME);
      assertThat(e.getReason()).isEqualTo("Not known by the federation");
      assertThat(e.getRecord().getState()).isEqualTo(PeerState.VALID);
    });
  }

  private HeldTrustMark fetched() {
    return TestPeers.nonNull(this.store.get(id(LEAF))).getTrustMarks().stream()
        .filter(HeldTrustMark::isFetched)
        .findFirst()
        .orElseThrow();
  }

  private FederationPeerJobs jobs(final @Nullable List<PeerDiscovery> discoveries) {
    return new FederationPeerJobs(this.source, null, discoveries, null, null, this.clockSettings);
  }

}
