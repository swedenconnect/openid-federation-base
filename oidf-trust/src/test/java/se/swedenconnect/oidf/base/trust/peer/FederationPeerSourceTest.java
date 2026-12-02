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

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.keys.EntityJwks;
import se.swedenconnect.oidf.base.keys.JwksRepresentation;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.EventRecorder;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.event.PeerUpdatedEvent;
import se.swedenconnect.oidf.base.trust.peer.resolve.PeerResolutionException;
import se.swedenconnect.oidf.base.trust.peer.resolve.PeerResolver;
import se.swedenconnect.oidf.base.trust.peer.store.InMemoryPeerStore;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkCollector;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.LEAF;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TA;

/**
 * Test cases for {@link FederationPeerSource}, run through a {@link PeerRegistry}.
 *
 * @author Martin Lindström
 */
class FederationPeerSourceTest {

  private static final String TA2 = "https://ta2.example.com";

  private static final String OTHER_TYPE = "https://ta.example.com/tm/other";

  private static final EntityType RP = EntityType.OPENID_RELYING_PARTY;

  private static final URI JWKS_URI = URI.create(LEAF + "/jwks.json");

  private static final URI SIGNED_JWKS_URI = URI.create(LEAF + "/jwks.jose");

  private final TestPeers.MovableClock clock = new TestPeers.MovableClock();

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final ScriptedResolver resolver = new ScriptedResolver();

  private final TestJwksFetcher fetcher = new TestJwksFetcher();

  private final AtomicReference<Map<String, Object>> keyParameters = new AtomicReference<>(Map.of());

  private TestFederation federation;

  private EntityTrust trust;

  private ResolvedEntity resolved;

  private Instant exp;

  @BeforeEach
  void setUp() throws Exception {
    this.federation = TestPeers.federation().subordinate(TA2, "https://other.example.com")
        .trustMarkIssuers(TA, OTHER_TYPE, TA).trustMarkEndpoint(TA);
    this.trust = EntityTrust.of("test", this.federation.trusted(TA), this.federation.trusted(TA2));
    this.resolved = TestPeers.resolveLocally(this.federation);
    this.exp = this.resolved.getTrustChain().getSubjectConfiguration().getExpirationTime();
    this.resolver.answer(TA, this.resolved);
  }

  @Test
  void resolvedOnMiss() throws Exception {
    final PeerRegistry<String> registry = this.registry(this.builder().build(), null);
    final PeerRecord<String> peer = TestPeers.nonNull(registry.get(id(LEAF)));

    assertThat(peer).isNotNull();
    assertThat(peer.getState()).isEqualTo(PeerState.VALID);
    assertThat(peer.getSource()).isEqualTo(PeerRecord.FEDERATION_SOURCE);
    assertThat(Objects.requireNonNull(peer.getMetadata()).getMetadata(RP)).containsEntry("client_name", "Leaf");
    assertThat(peer.getExpirationTime()).isEqualTo(this.exp);
    assertThat(peer.getRemovalTime()).isEqualTo(this.exp);
    assertThat(peer.getTrustMarks()).hasSize(1).allMatch(t -> !t.isFetched());
    assertThat(registry.getValid(id(LEAF))).isNotNull();
    assertThat(registry.get(id(LEAF))).isNotNull();
    assertThat(this.resolver.calls).containsExactly(TA);
    assertThat(registry.getAll()).hasSize(1);
  }

  @Test
  void noResolveOnMiss() throws Exception {
    final PeerRegistry<String> registry = this.registry(this.builder()
        .settings(FederationPeerSettings.builder().resolveOnMiss(false).build()).build(), null);
    assertThat(registry.get(id(LEAF))).isNull();
    assertThat(this.resolver.calls).isEmpty();

    assertThat(registry.resolve(id(LEAF), null).getState()).isEqualTo(PeerState.VALID);
    assertThat(registry.get(id(LEAF))).isNotNull();
  }

  @Test
  void notFound() throws Exception {
    this.resolver.answer(TA, null);
    final PeerRegistry<String> registry = this.registry(this.builder().build(), null);

    final PeerRecord<String> peer = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(peer.getState()).isEqualTo(PeerState.NOT_FOUND);
    assertThat(peer.getRemovalTime()).isEqualTo(NOW.plus(FederationPeerSettings.DEFAULT_NOT_FOUND_TIME));
    assertThat(registry.getValid(id(LEAF))).isNull();
    assertThat(registry.getAll()).isEmpty();
    assertThat(this.resolver.calls).containsExactly(TA, TA2);

    this.clock.advance(FederationPeerSettings.DEFAULT_NOT_FOUND_TIME);
    this.resolver.answer(TA, this.resolved);
    assertThat(TestPeers.nonNull(registry.get(id(LEAF))).getState()).isEqualTo(PeerState.VALID);
  }

  @Test
  void failure() {
    this.resolver.fail();
    final PeerRegistry<String> registry = this.registry(this.builder().build(), null);
    assertThatThrownBy(() -> registry.get(id(LEAF))).isInstanceOf(PeerRegistryException.class);
    assertThat(this.resolver.calls).containsExactly(TA);
    assertThat(registry.getAll()).isEmpty();
  }

  @Test
  void trustAnchorOrder() throws Exception {
    this.resolver.answer(TA2, this.resolved);
    final PeerRegistry<String> registry = this.registry(this.builder().trustAnchors(List.of(id(TA2), id(TA)))
        .build(), null);
    assertThat(TestPeers.nonNull(registry.get(id(LEAF))).getState()).isEqualTo(PeerState.VALID);
    assertThat(this.resolver.calls).containsExactly(TA2);

    assertThatThrownBy(() -> this.builder().trustAnchors(List.of(id("https://unknown.example.com"))).build())
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void expiredPeerIsResolvedAgain() throws Exception {
    final PeerRegistry<String> registry = this.registry(this.builder()
        .settings(FederationPeerSettings.builder().expiryThreshold(Duration.ofDays(1)).build()).build(), null);
    final PeerRecord<String> first = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(first.getRemovalTime()).isEqualTo(this.exp.plus(Duration.ofDays(1)));

    this.clock.advance(Duration.between(NOW, this.exp));
    this.resolver.fail();
    assertThat(registry.get(id(LEAF))).isEqualTo(first);
    assertThat(registry.get(id(LEAF))).isEqualTo(first);
    assertThat(this.resolver.calls).containsExactly(TA, TA);

    this.clock.advance(FederationPeerSettings.DEFAULT_RETRY_DELAY);
    this.resolver.answer(TA, this.resolved);
    final PeerRecord<String> renewed = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(renewed.getResolvedAt()).isEqualTo(this.exp.plus(FederationPeerSettings.DEFAULT_RETRY_DELAY));
    assertThat(this.resolver.calls).hasSize(3);
  }

  @Test
  void expiredPastThresholdIsGone() throws Exception {
    final PeerRegistry<String> registry = this.registry(this.builder().build(), null);
    registry.get(id(LEAF));
    this.clock.advance(Duration.between(NOW, this.exp));
    this.resolver.fail();
    assertThatThrownBy(() -> registry.get(id(LEAF))).isInstanceOf(PeerRegistryException.class);
  }

  @Test
  void retainedUntilExpiry() throws Exception {
    final PeerRegistry<String> registry = this.registry(this.builder().build(), null);
    registry.get(id(LEAF));
    this.clock.advance(Duration.ofHours(1));
    this.resolver.answer(TA, null);

    final PeerRecord<String> retained = registry.resolve(id(LEAF), null);
    assertThat(retained.getState()).isEqualTo(PeerState.VALID);
    assertThat(retained.isRetained()).isTrue();
    assertThat(retained.getRetainedSince()).isEqualTo(NOW.plus(Duration.ofHours(1)));
    assertThat(retained.getRemovalTime()).isEqualTo(this.exp);
    assertThat(registry.resolve(id(LEAF), null).getRetainedSince()).isEqualTo(NOW.plus(Duration.ofHours(1)));

    this.resolver.answer(TA, this.resolved);
    assertThat(registry.resolve(id(LEAF), null).isRetained()).isFalse();
  }

  @Test
  void notKeptUntilExpiry() throws Exception {
    final PeerRegistry<String> registry = this.registry(this.builder()
        .settings(FederationPeerSettings.builder().keepUntilExpiry(false).build()).build(), null);
    registry.get(id(LEAF));
    this.resolver.answer(TA, null);
    assertThat(registry.resolve(id(LEAF), null).getState()).isEqualTo(PeerState.NOT_FOUND);
  }

  @Test
  void pluginsAndFilter() throws Exception {
    final PeerPlugin rename = (entityId, resolvedEntity, current) -> new PeerChanges(
        ResolvedMetadata.of(Map.of(RP.getValue(), Map.of("client_name", "Renamed"))), current.trustMarkTypes());
    final PeerPlugin assign = (entityId, resolvedEntity, current) -> new PeerChanges(current.metadata(),
        Set.of("https://example.com/approved"));
    final FederationPeerSource<String> source = this.builder().plugin(rename).plugin(assign).build();

    final PeerRegistry<String> registry =
        this.registry(source, PeerFilter.trustMark("https://example.com/approved"));
    final PeerRecord<String> peer = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(peer.getState()).isEqualTo(PeerState.VALID);
    assertThat(Objects.requireNonNull(peer.getMetadata()).getMetadata(RP)).containsEntry("client_name", "Renamed");
    assertThat(peer.getAssignedTrustMarkTypes()).containsExactly("https://example.com/approved");

    final PeerRegistry<String> rejecting = this.registry(this.builder().build(),
        PeerFilter.blockList(List.of(id(LEAF))));
    final PeerRecord<String> rejected = TestPeers.nonNull(rejecting.get(id(LEAF)));
    assertThat(rejected.getState()).isEqualTo(PeerState.REJECTED);
    assertThat(rejected.getReason()).isEqualTo("On the block list");
    assertThat(rejected.getRemovalTime()).isEqualTo(this.exp);
    assertThat(rejected.getMetadata()).isNull();
  }

  @Test
  void missingMetadataIsRejected() throws Exception {
    final PeerRegistry<String> registry = this.registry(new FederationPeerSource<>(EntityType.OPENID_PROVIDER,
        this.trust, null, this.resolver, TestJwksFetcher.noKeys(), new InMemoryPeerStore<>(this.clockSettings), null,
        null, null, null, null, this.clockSettings), null);
    assertThat(TestPeers.nonNull(registry.get(id(LEAF))).getState()).isEqualTo(PeerState.REJECTED);
  }

  @Test
  void validator() throws Exception {
    final List<String> previousData = new ArrayList<>();
    final PeerValidator<String> validator = (candidate, previous) -> {
      previousData.add(String.valueOf(previous != null ? previous.getData() : null));
      return previous == null
          ? PeerValidation.invalid("Keys not available", "first", NOW.plus(Duration.ofMinutes(10)))
          : PeerValidation.valid(previous.getData() + "+second");
    };
    final PeerRegistry<String> registry = this.registry(this.builder().validator(validator).build(), null);

    final PeerRecord<String> invalid = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(invalid.getState()).isEqualTo(PeerState.INVALID);
    assertThat(invalid.getReason()).isEqualTo("Keys not available");
    assertThat(invalid.getRecheckTime()).isEqualTo(NOW.plus(Duration.ofMinutes(10)));
    assertThat(TestPeers.nonNull(registry.get(id(LEAF))).getState()).isEqualTo(PeerState.INVALID);

    this.clock.advance(Duration.ofMinutes(10));
    final PeerRecord<String> valid = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(valid.getState()).isEqualTo(PeerState.VALID);
    assertThat(valid.getData()).isEqualTo("first+second");
    assertThat(previousData).containsExactly("null", "first");

    assertThat(TestPeers.nonNull(registry.updateData(id(LEAF), d -> d + "+third")).getData())
        .isEqualTo("first+second+third");
    assertThat(registry.updateData(id("https://unknown.example.com"), d -> "x")).isNull();
  }

  @Test
  void requestTrustMark() throws Exception {
    final TrustMarkCollector collector = new TrustMarkCollector(this.federation, new TrustChainValidator(CLOCK), null,
        null, null, CLOCK);
    final PeerRegistry<String> registry = this.registry(this.builder().trustMarkCollector(collector).build(), null);

    final PeerRecord<String> missing = TestPeers.nonNull(registry.requestTrustMark(id(LEAF), OTHER_TYPE));
    assertThat(missing.getMissingTrustMarkTypes()).containsEntry(OTHER_TYPE, NOW);
    registry.requestTrustMark(id(LEAF), OTHER_TYPE);
    assertThat(this.federation.calls()).filteredOn(c -> c.startsWith("trust-mark")).hasSize(1);

    this.federation.issueTrustMarkAtIssuer(TA, LEAF, OTHER_TYPE, Duration.ofDays(1));
    this.clock.advance(FederationPeerSettings.DEFAULT_MISSING_TRUST_MARK_TIME);
    final PeerRecord<String> obtained = TestPeers.nonNull(registry.requestTrustMark(id(LEAF), OTHER_TYPE));
    assertThat(obtained.getTrustMarkTypes()).contains(OTHER_TYPE);
    assertThat(obtained.getMissingTrustMarkTypes()).isEmpty();
    assertThat(obtained.getTrustMarks()).filteredOn(HeldTrustMark::isFetched).hasSize(1);
    registry.requestTrustMark(id(LEAF), OTHER_TYPE);
    assertThat(this.federation.calls()).filteredOn(c -> c.startsWith("trust-mark")).hasSize(2);

    final PeerRecord<String> renewed = registry.resolve(id(LEAF), null);
    assertThat(renewed.getTrustMarks()).filteredOn(HeldTrustMark::isFetched).hasSize(1);

    final PeerRegistry<String> other = this.registry(this.builder().trustMarkCollector(collector).build(), null);
    other.get(id(LEAF));
    this.federation.unavailable(TA);
    assertThatThrownBy(() -> other.requestTrustMark(id(LEAF), OTHER_TYPE)).isInstanceOf(PeerRegistryException.class);
    assertThat(TestPeers.nonNull(other.get(id(LEAF))).getMissingTrustMarkTypes()).isEmpty();
    assertThatThrownBy(() -> this.registry(this.builder().build(), null).requestTrustMark(id(LEAF), OTHER_TYPE))
        .isInstanceOf(IllegalStateException.class);
  }

  @Test
  void expiredTrustMarkIsNotGiven() throws Exception {
    final TrustMarkCollector collector = new TrustMarkCollector(this.federation, new TrustChainValidator(CLOCK), null,
        null, null, CLOCK);
    final PeerRegistry<String> registry = this.registry(this.builder().trustMarkCollector(collector).build(), null);
    this.federation.issueTrustMarkAtIssuer(TA, LEAF, OTHER_TYPE, Duration.ofDays(1));
    assertThat(TestPeers.nonNull(registry.requestTrustMark(id(LEAF), OTHER_TYPE)).getTrustMarkTypes())
        .contains(OTHER_TYPE);

    this.clock.advance(Duration.ofDays(1));
    final PeerRecord<String> peer = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(peer.getTrustMarkTypes()).doesNotContain(OTHER_TYPE);
    assertThat(peer.getTrustMarks()).noneMatch(HeldTrustMark::isFetched);
    assertThat(registry.getAll().getFirst().getTrustMarkTypes()).doesNotContain(OTHER_TYPE);
  }

  private FederationPeerSource.Builder<String> builder() {
    return FederationPeerSource.<String>builder(RP, this.trust, this.resolver,
        this.fetcher.resolver(this.clockSettings), new InMemoryPeerStore<>(this.clockSettings))
        .clockSettings(this.clockSettings);
  }

  /**
   * A builder whose plugin adds the key parameters of {@link #keyParameters} to the metadata.
   */
  private FederationPeerSource.Builder<String> keysBuilder() {
    return this.builder().plugin((entityId, resolved, current) -> {
      final Map<String, Object> rp = new LinkedHashMap<>(Objects.requireNonNull(current.metadata().getMetadata(RP)));
      rp.putAll(this.keyParameters.get());
      return new PeerChanges(ResolvedMetadata.of(Map.of(RP.getValue(), rp)), current.trustMarkTypes());
    });
  }

  private PeerRegistry<String> registry(final FederationPeerSource<String> source, final @Nullable PeerFilter filter) {
    return new PeerRegistry<>(List.of(source), filter, this.clockSettings);
  }

  @Test
  void noKeysPublished() throws Exception {
    final PeerRecord<String> peer = TestPeers.nonNull(this.registry(this.builder().build(), null).get(id(LEAF)));
    assertThat(peer.getKeys()).isNull();
    assertThat(Objects.requireNonNull(peer.getMetadata()).getMetadata(RP)).doesNotContainKey("jwks");
    assertThat(this.fetcher.calls).isEmpty();
  }

  @Test
  void keysFromJwksUri() throws Exception {
    this.fetcher.plain.put(JWKS_URI, new JWKSet(TestJwksFetcher.key("rp-1")));
    this.keyParameters.set(Map.of("jwks_uri", JWKS_URI.toString()));
    final List<String> seen = new ArrayList<>();
    final PeerRegistry<String> registry = this.registry(this.keysBuilder()
        .validator((candidate, previous) -> {
          seen.add(String.valueOf(Objects.requireNonNull(candidate.getMetadata()).getMetadata(RP)));
          return PeerValidation.valid("checked");
        })
        .build(), null);

    final PeerRecord<String> peer = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(peer.getState()).isEqualTo(PeerState.VALID);
    final EntityJwks keys = Objects.requireNonNull(peer.getKeys());
    assertThat(keys.getRepresentation()).isEqualTo(JwksRepresentation.JWKS_URI);
    assertThat(keys.getUri()).isEqualTo(JWKS_URI);
    final Map<String, Object> rp = Objects.requireNonNull(Objects.requireNonNull(peer.getMetadata()).getMetadata(RP));
    assertThat(rp).doesNotContainKey("jwks_uri").containsKey("jwks").containsEntry("client_name", "Leaf");
    assertThat(JWKSet.parse(JSONObjectUtils.toJSONString(JSONObjectUtils.getJSONObject(rp, "jwks")))
        .getKeyByKeyId("rp-1")).isNotNull();
    assertThat(seen).singleElement().asString().contains("rp-1");
    assertThat(Objects.requireNonNull(peer.getResolvedEntity()).getMetadata().getMetadata(RP))
        .doesNotContainKey("jwks");
  }

  @Test
  void keysFromSignedJwksUri() throws Exception {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", LEAF);
    claims.put("sub", LEAF);
    claims.put("iat", NOW.getEpochSecond());
    claims.put("keys", new JWKSet(TestJwksFetcher.key("signed-1")).toJSONObject().get("keys"));
    this.fetcher.signed.put(SIGNED_JWKS_URI, SignedJwksJwt.parse(
        this.federation.signJwt(LEAF, SignedJwksJwt.TYPE, claims, Map.of(), null)));
    this.keyParameters.set(Map.of("signed_jwks_uri", SIGNED_JWKS_URI.toString()));

    final PeerRecord<String> peer = TestPeers.nonNull(this.registry(this.keysBuilder().build(), null).get(id(LEAF)));
    assertThat(Objects.requireNonNull(peer.getKeys()).getRepresentation())
        .isEqualTo(JwksRepresentation.SIGNED_JWKS_URI);
    assertThat(peer.getKeys().hasKey("signed-1")).isTrue();
    assertThat(Objects.requireNonNull(peer.getMetadata()).getMetadata(RP)).doesNotContainKey("signed_jwks_uri");
  }

  @Test
  void keysNotObtained() throws Exception {
    this.keyParameters.set(Map.of("jwks_uri", JWKS_URI.toString()));
    final PeerRegistry<String> registry = this.registry(this.keysBuilder().build(), null);

    final PeerRecord<String> invalid = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(invalid.getState()).isEqualTo(PeerState.INVALID);
    assertThat(invalid.getReason()).contains("keys could not be obtained");
    assertThat(invalid.getKeys()).isNull();
    assertThat(invalid.getRecheckTime()).isEqualTo(NOW.plus(FederationPeerSettings.DEFAULT_RETRY_DELAY));

    this.fetcher.plain.put(JWKS_URI, new JWKSet(TestJwksFetcher.key("rp-1")));
    this.clock.advance(FederationPeerSettings.DEFAULT_RETRY_DELAY);
    assertThat(TestPeers.nonNull(registry.get(id(LEAF))).getState()).isEqualTo(PeerState.VALID);
  }

  @Test
  void keysKeptOnlyForTheSameUrl() throws Exception {
    this.fetcher.plain.put(JWKS_URI, new JWKSet(TestJwksFetcher.key("rp-1")));
    this.keyParameters.set(Map.of("jwks_uri", JWKS_URI.toString()));
    final PeerRegistry<String> registry = this.registry(this.keysBuilder().build(), null);
    final EntityJwks first = Objects.requireNonNull(TestPeers.nonNull(registry.get(id(LEAF))).getKeys());

    this.fetcher.plain.clear();
    final PeerRecord<String> kept = registry.resolve(id(LEAF), null);
    assertThat(kept.getState()).isEqualTo(PeerState.VALID);
    assertThat(kept.getKeys()).isSameAs(first);

    this.keyParameters.set(Map.of("jwks_uri", JWKS_URI + "2"));
    final PeerRecord<String> moved = registry.resolve(id(LEAF), null);
    assertThat(moved.getState()).isEqualTo(PeerState.INVALID);
    assertThat(moved.getKeys()).isNull();
  }

  @Test
  void refreshKeys() throws Exception {
    this.fetcher.plain.put(JWKS_URI, new JWKSet(TestJwksFetcher.key("rp-1")));
    this.keyParameters.set(Map.of("jwks_uri", JWKS_URI.toString()));
    final EventRecorder recorder = new EventRecorder();
    final PeerRegistry<String> registry =
        this.registry(this.keysBuilder().listeners(recorder.listeners()).build(), null);
    final PeerRecord<String> first = TestPeers.nonNull(registry.get(id(LEAF)));
    this.fetcher.plain.put(JWKS_URI, new JWKSet(TestJwksFetcher.key("rp-2")));

    assertThat(TestPeers.nonNull(registry.refreshKeys(id(LEAF), "rp-1")).getKeys()).isSameAs(first.getKeys());
    assertThat(TestPeers.nonNull(registry.refreshKeys(id(LEAF), "rp-2")).getKeys()).isSameAs(first.getKeys());
    assertThat(this.fetcher.calls).hasSize(1);

    this.clock.advance(JwksResolver.DEFAULT_MIN_REFRESH_INTERVAL);
    final PeerRecord<String> refreshed = TestPeers.nonNull(registry.refreshKeys(id(LEAF), "rp-2"));
    assertThat(Objects.requireNonNull(refreshed.getKeys()).hasKey("rp-2")).isTrue();
    assertThat(String.valueOf(Objects.requireNonNull(refreshed.getMetadata()).getMetadata(RP))).contains("rp-2");
    assertThat(this.fetcher.calls).last().isEqualTo(JWKS_URI + " REFRESH");
    assertThat(Objects.requireNonNull(TestPeers.nonNull(registry.get(id(LEAF))).getKeys()).hasKey("rp-2")).isTrue();
    assertThat(recorder.of(PeerUpdatedEvent.class)).singleElement()
        .satisfies(e -> assertThat(e.getChanges()).containsExactlyInAnyOrder(PeerUpdatedEvent.Change.METADATA,
            PeerUpdatedEvent.Change.KEYS));
  }

  /**
   * A resolver that gives a set answer per Trust Anchor, and records the Trust Anchors it is asked about.
   */
  private static final class ScriptedResolver implements PeerResolver {

    private final Map<String, @Nullable ResolvedEntity> answers = new HashMap<>();

    private final Set<String> failing = new HashSet<>();

    private final List<String> calls = new ArrayList<>();

    void answer(final String trustAnchor, final @Nullable ResolvedEntity answer) {
      this.failing.remove(trustAnchor);
      this.answers.put(trustAnchor, answer);
    }

    void fail() {
      this.failing.add(TA);
    }

    @Override
    public @Nullable ResolvedEntity resolve(final @NonNull EntityID subject, final @NonNull EntityID trustAnchor,
        final @NonNull EntityType entityType, final @Nullable List<EntityID> knownPath)
        throws PeerResolutionException {
      this.calls.add(trustAnchor.getValue());
      if (this.failing.contains(trustAnchor.getValue())) {
        throw new PeerResolutionException("Down", null);
      }
      return this.answers.get(trustAnchor.getValue());
    }
  }

}
