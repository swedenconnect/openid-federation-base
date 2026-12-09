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
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.keys.JwksRepresentation;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.peer.TestPeers.TestData;
import se.swedenconnect.oidf.base.trust.peer.store.InMemoryPeerStore;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.LEAF;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.RESOLVER;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TA;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TYPE;

/**
 * Test cases for {@link PeerRegistry}, {@link StaticPeerSource}, {@link PeerFilter} and {@link PeerValidation}.
 *
 * @author Martin Lindström
 */
class PeerRegistryTest {

  private static final String STATIC = "https://static.example.com";

  private static final EntityType RP = EntityType.OPENID_RELYING_PARTY;

  private static final JwksResolver NO_KEYS = TestJwksFetcher.noKeys();

  private final TestFederation federation = TestPeers.federation();

  @Test
  void sourcesInOrder() throws Exception {
    final StaticPeerSource first = new StaticPeerSource("first", RP,
        List.of(PeerRecord.valid(id(LEAF), "first", TestPeers.metadata("First"), Set.of(), new TestData("a"))),
        NO_KEYS, null);
    final StaticPeerSource second = new StaticPeerSource("second", RP,
        List.of(PeerRecord.valid(id(LEAF), "second", TestPeers.metadata("Second"), Set.of(), new TestData("b")),
            PeerRecord.valid(id(STATIC), "second", TestPeers.metadata("Static"), Set.of(), new TestData("c"))),
        NO_KEYS, null);
    final PeerRegistry registry = new PeerRegistry(List.of(first, second), null, CLOCK);

    assertThat(TestPeers.nonNull(registry.get(id(LEAF))).getSource()).isEqualTo("first");
    assertThat(TestPeers.nonNull(registry.get(id(STATIC))).getSource()).isEqualTo("second");
    assertThat(registry.get(id("https://unknown.example.com"))).isNull();
    assertThat(registry.getAll()).extracting(PeerRecord::getSource).containsExactly("first", "second");
    assertThat(registry.getFederationSource()).isNull();
    assertThatThrownBy(() -> registry.resolve(id(LEAF), null)).isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> registry.updateData(id(LEAF), d -> d)).isInstanceOf(IllegalStateException.class);

    assertThatThrownBy(() -> new PeerRegistry(List.of(first, first), null, CLOCK))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new PeerRegistry(List.of(), null, CLOCK))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void notFoundFallsThrough() throws Exception {
    final ResolvedEntity resolved = TestPeers.resolveLocally(this.federation);
    final FederationPeerSource federationSource = FederationPeerSource.builder(
            EntityType.OPENID_RELYING_PARTY, EntityTrust.of("test", this.federation.trusted(TA)),
            (subject, trustAnchor, entityType, knownPath) -> subject.equals(id(LEAF)) ? resolved : null,
            NO_KEYS, new InMemoryPeerStore(CLOCK))
        .clockSettings(CLOCK)
        .build();
    final StaticPeerSource configured = new StaticPeerSource("static", RP,
        List.of(PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(), null)), NO_KEYS, null);
    final PeerRegistry registry = new PeerRegistry(List.of(federationSource, configured), null, CLOCK);

    assertThat(TestPeers.nonNull(registry.get(id(LEAF))).isFederationPeer()).isTrue();
    assertThat(TestPeers.nonNull(registry.get(id(STATIC))).getSource()).isEqualTo("static");
    assertThat(TestPeers.nonNull(registry.get(id("https://unknown.example.com"))).getState())
        .isEqualTo(PeerState.NOT_FOUND);
    assertThat(registry.getAll()).extracting(PeerRecord::getEntityId).containsExactly(id(LEAF), id(STATIC));
    assertThat(registry.getFederationSource()).isSameAs(federationSource);

    assertThatThrownBy(() -> new PeerRegistry(List.of(federationSource, federationSource), null, CLOCK))
        .isInstanceOf(IllegalArgumentException.class);
    final StaticPeerSource providers = new StaticPeerSource("providers", EntityType.OPENID_PROVIDER,
        List.of(), NO_KEYS, null);
    assertThatThrownBy(() -> new PeerRegistry(List.of(federationSource, providers), null, CLOCK))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("openid_provider");
    assertThatThrownBy(() -> new PeerRegistry(List.of(configured, providers), null, CLOCK))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void filterOnRead() throws Exception {
    final StaticPeerSource source = new StaticPeerSource("static", RP,
        List.of(PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(TYPE), null),
            PeerRecord.valid(id(LEAF), "static", TestPeers.metadata("Leaf"), Set.of(), null)), NO_KEYS, null);
    final PeerRegistry registry = new PeerRegistry(List.of(source), PeerFilter.trustMark(TYPE), CLOCK);

    assertThat(registry.getValid(id(STATIC))).isNotNull();
    final PeerRecord rejected = TestPeers.nonNull(registry.get(id(LEAF)));
    assertThat(rejected.getState()).isEqualTo(PeerState.REJECTED);
    assertThat(rejected.getReason()).contains(TYPE);
    assertThat(registry.getValid(id(LEAF))).isNull();
    assertThat(registry.getAll()).extracting(PeerRecord::getState)
        .containsExactly(PeerState.VALID, PeerState.REJECTED);
  }

  @Test
  void staticSource() {
    final PeerValidator validator = (candidate, previous) -> candidate.getEntityId().equals(id(LEAF))
        ? PeerValidation.invalid("No redirect URIs", new TestData("kept"), null)
        : PeerValidation.valid(new TestData("checked"));
    final StaticPeerSource source = new StaticPeerSource("static", RP,
        List.of(PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(), null),
            PeerRecord.valid(id(LEAF), "static", TestPeers.metadata("Leaf"), Set.of(TYPE), null)), NO_KEYS, validator);

    assertThat(source.getName()).isEqualTo("static");
    assertThat(TestPeers.nonNull(source.get(id(STATIC))).getData()).isEqualTo(new TestData("checked"));
    final PeerRecord invalid = TestPeers.nonNull(source.get(id(LEAF)));
    assertThat(invalid.getState()).isEqualTo(PeerState.INVALID);
    assertThat(invalid.getReason()).isEqualTo("No redirect URIs");
    assertThat(invalid.getData()).isEqualTo(new TestData("kept"));
    assertThat(invalid.getAssignedTrustMarkTypes()).containsExactly(TYPE);
    assertThat(source.getAll()).hasSize(2);

    assertThatThrownBy(() -> new StaticPeerSource("static", RP,
        List.of(PeerRecord.valid(id(STATIC), "other", TestPeers.metadata("Static"), Set.of(), null)), NO_KEYS, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new StaticPeerSource("static", RP,
        List.of(PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(), null),
            PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(), null)), NO_KEYS, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new StaticPeerSource("static", RP,
        List.of(TestPeers.notFound(id(STATIC), NOW)), NO_KEYS, null)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void staticKeys() throws Exception {
    final TestPeers.MovableClock clock = new TestPeers.MovableClock();
    final ClockSettings clockSettings = ClockSettings.defaults().withClock(clock);
    final TestJwksFetcher fetcher = new TestJwksFetcher();
    final URI jwksUri = URI.create(STATIC + "/jwks.json");
    final List<EntityID> validated = new ArrayList<>();
    final StaticPeerSource source = new StaticPeerSource("static", RP,
        List.of(PeerRecord.valid(id(STATIC), "static", rp(Map.of("jwks_uri", jwksUri.toString())), Set.of(), null)),
        fetcher.resolver(clockSettings), (candidate, previous) -> {
          validated.add(candidate.getEntityId());
          return PeerValidation.valid(null);
        });
    final PeerRegistry registry = new PeerRegistry(List.of(source), null, clockSettings);
    assertThat(fetcher.calls).isEmpty();

    final PeerRecord failed = TestPeers.nonNull(registry.get(id(STATIC)));
    assertThat(failed.getState()).isEqualTo(PeerState.INVALID);
    assertThat(failed.getReason()).contains("keys could not be obtained");
    assertThat(failed.getErrorCode()).isEqualTo(ErrorCodes.FETCH_CONNECTION_ERROR);
    assertThat(validated).isEmpty();

    fetcher.plain.put(jwksUri, new JWKSet(TestJwksFetcher.key("s-1")));
    final PeerRecord peer = TestPeers.nonNull(registry.get(id(STATIC)));
    assertThat(peer.getState()).isEqualTo(PeerState.VALID);
    assertThat(Objects.requireNonNull(peer.getKeys()).hasKey("s-1")).isTrue();
    assertThat(Objects.requireNonNull(peer.getMetadata()).getMetadata(RP)).containsKey("jwks")
        .doesNotContainKey("jwks_uri");
    assertThat(registry.get(id(STATIC))).isSameAs(peer);
    assertThat(fetcher.calls).hasSize(2);
    assertThat(validated).hasSize(1);

    fetcher.plain.put(jwksUri, new JWKSet(TestJwksFetcher.key("s-2")));
    assertThat(TestPeers.nonNull(registry.refreshKeys(id(STATIC), "s-1")).getKeys()).isSameAs(peer.getKeys());
    assertThat(TestPeers.nonNull(registry.refreshKeys(id(STATIC), "s-2")).getKeys()).isSameAs(peer.getKeys());
    clock.advance(JwksResolver.DEFAULT_MIN_REFRESH_INTERVAL);
    final PeerRecord refreshed = TestPeers.nonNull(registry.refreshKeys(id(STATIC), "s-2"));
    assertThat(Objects.requireNonNull(refreshed.getKeys()).hasKey("s-2")).isTrue();
    assertThat(fetcher.calls).last().isEqualTo(jwksUri + " REFRESH");
    assertThat(validated).hasSize(2);

    fetcher.plain.put(jwksUri, new JWKSet(TestJwksFetcher.key("s-3")));
    final PeerJobResult renewed = registry.renewStaticPeers();
    assertThat(renewed.getProcessed()).isEqualTo(1);
    assertThat(renewed.getChanged()).isEqualTo(1);
    assertThat(renewed.getFailed()).isZero();
    assertThat(Objects.requireNonNull(TestPeers.nonNull(registry.get(id(STATIC))).getKeys()).hasKey("s-3")).isTrue();

    fetcher.plain.clear();
    final PeerJobResult notRenewed = registry.renewStaticPeers();
    assertThat(notRenewed.getFailed()).isEqualTo(1);
    final PeerRecord kept = TestPeers.nonNull(registry.get(id(STATIC)));
    assertThat(kept.getState()).isEqualTo(PeerState.VALID);
    assertThat(Objects.requireNonNull(kept.getKeys()).hasKey("s-3")).isTrue();
  }

  @Test
  void staticSignedJwksUri() {
    final TestJwksFetcher fetcher = new TestJwksFetcher();
    final Map<String, Object> jwks = new JWKSet(TestJwksFetcher.key("s-1")).toJSONObject();
    final StaticPeerSource source = new StaticPeerSource("static", RP,
        List.of(PeerRecord.valid(id(STATIC), "static",
                rp(Map.of("signed_jwks_uri", STATIC + "/jwks.jose")), Set.of(), null),
            PeerRecord.valid(id(LEAF), "static",
                rp(Map.of("signed_jwks_uri", LEAF + "/jwks.jose", "jwks", jwks)), Set.of(), null),
            PeerRecord.valid(id(TA), "static", TestPeers.metadata("No keys"), Set.of(), null),
            PeerRecord.valid(id(RESOLVER), "static",
                rp(Map.of("signed_jwks_uri", RESOLVER + "/jwks.jose", "jwks_uri", RESOLVER + "/jwks.json")), Set.of(),
                null)),
        fetcher.resolver(), null);
    fetcher.plain.put(URI.create(RESOLVER + "/jwks.json"), new JWKSet(TestJwksFetcher.key("im-1")));

    final PeerRecord unverifiable = TestPeers.nonNull(source.get(id(STATIC)));
    assertThat(unverifiable.getState()).isEqualTo(PeerState.INVALID);
    assertThat(unverifiable.getReason()).contains("signed_jwks_uri");
    assertThat(unverifiable.getErrorCode()).isEqualTo(ErrorCodes.INVALID_JWKS);
    final PeerRecord inline = TestPeers.nonNull(source.get(id(LEAF)));
    assertThat(inline.getState()).isEqualTo(PeerState.VALID);
    assertThat(Objects.requireNonNull(inline.getKeys()).getRepresentation()).isEqualTo(JwksRepresentation.JWKS);
    assertThat(Objects.requireNonNull(inline.getMetadata()).getMetadata(RP)).doesNotContainKey("signed_jwks_uri");
    final PeerRecord byUri = TestPeers.nonNull(source.get(id(RESOLVER)));
    assertThat(byUri.getState()).isEqualTo(PeerState.VALID);
    assertThat(Objects.requireNonNull(byUri.getKeys()).getRepresentation()).isEqualTo(JwksRepresentation.JWKS_URI);
    assertThat(Objects.requireNonNull(byUri.getKeys()).hasKey("im-1")).isTrue();
    final PeerRecord noKeys = TestPeers.nonNull(source.get(id(TA)));
    assertThat(noKeys.getKeys()).isNull();
    assertThat(source.refreshKeys(id(TA), "x")).isSameAs(noKeys);
    assertThat(source.refreshKeys(id("https://unknown.example.com"), "x")).isNull();
    assertThat(source.renew().getProcessed()).isEqualTo(2);
  }

  @Test
  void staticMetadataUri() {
    final EntityType op = EntityType.OPENID_PROVIDER;
    final TestJwksFetcher fetcher = new TestJwksFetcher();
    final URI uri = URI.create(STATIC + "/.well-known/openid-configuration");
    final URI jwksUri = URI.create(STATIC + "/jwks.json");
    final List<EntityID> validated = new ArrayList<>();
    final StaticPeerSource source = new StaticPeerSource("static", op, List.of(), Map.of(id(STATIC), uri),
        fetcher.resolver(), fetcher, (candidate, previous) -> {
          validated.add(candidate.getEntityId());
          return PeerValidation.valid(null);
        });
    assertThat(fetcher.calls).isEmpty();

    final PeerRecord unavailable = TestPeers.nonNull(source.get(id(STATIC)));
    assertThat(unavailable.getState()).isEqualTo(PeerState.INVALID);
    assertThat(unavailable.getReason()).contains("could not be obtained");
    assertThat(source.renew().getProcessed()).isEqualTo(1);

    fetcher.metadata.put(uri, Map.of("issuer", "https://other.example.com", "jwks_uri", jwksUri.toString()));
    final PeerRecord otherIssuer = TestPeers.nonNull(source.get(id(STATIC)));
    assertThat(otherIssuer.getState()).isEqualTo(PeerState.INVALID);
    assertThat(otherIssuer.getReason()).contains("issuer");
    assertThat(validated).isEmpty();

    fetcher.plain.put(jwksUri, new JWKSet(TestJwksFetcher.key("op-1")));
    fetcher.metadata.put(uri, Map.of("issuer", STATIC, "jwks_uri", jwksUri.toString(),
        "signed_jwks_uri", STATIC + "/jwks.jose"));
    final PeerRecord peer = TestPeers.nonNull(source.get(id(STATIC)));
    assertThat(peer.getState()).isEqualTo(PeerState.VALID);
    assertThat(Objects.requireNonNull(peer.getKeys()).hasKey("op-1")).isTrue();
    assertThat(Objects.requireNonNull(peer.getMetadata()).getMetadata(op)).containsEntry("issuer", STATIC)
        .containsKey("jwks").doesNotContainKeys("jwks_uri", "signed_jwks_uri");
    assertThat(source.get(id(STATIC))).isSameAs(peer);
    assertThat(validated).hasSize(1);

    fetcher.metadata.put(uri, Map.of("issuer", STATIC, "jwks_uri", jwksUri.toString(), "scopes_supported",
        List.of("openid")));
    final PeerJobResult renewed = source.renew();
    assertThat(renewed.getJob()).isEqualTo(StaticPeerSource.RENEWAL);
    assertThat(renewed.getProcessed()).isEqualTo(1);
    assertThat(renewed.getChanged()).isEqualTo(1);
    assertThat(renewed.getFailed()).isZero();
    assertThat(Objects.requireNonNull(TestPeers.nonNull(source.get(id(STATIC))).getMetadata()).getMetadata(op))
        .containsKey("scopes_supported");
    assertThat(source.renew().getChanged()).isZero();

    fetcher.metadata.clear();
    final PeerJobResult notRenewed = source.renew();
    assertThat(notRenewed.getFailed()).isEqualTo(1);
    final PeerRecord kept = TestPeers.nonNull(source.get(id(STATIC)));
    assertThat(kept.getState()).isEqualTo(PeerState.VALID);
    assertThat(Objects.requireNonNull(kept.getMetadata()).getMetadata(op)).containsKey("scopes_supported");

    assertThatThrownBy(() -> new StaticPeerSource("static", op, List.of(), Map.of(id(STATIC), uri),
        fetcher.resolver(), null, null)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new StaticPeerSource("static", op,
        List.of(PeerRecord.valid(id(STATIC), "static", TestPeers.metadata("Static"), Set.of(), null)),
        Map.of(id(STATIC), uri), fetcher.resolver(), fetcher, null)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new StaticPeerSource("static", op, List.of(),
        Map.of(new EntityID(STATIC + "?a=b"), uri), fetcher.resolver(), fetcher, null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void filters() throws Exception {
    final PeerRecord peer = PeerRecord.valid(id(LEAF), "static", TestPeers.metadata("Leaf"), Set.of(TYPE), null);
    final PeerFilter allow = PeerFilter.allowList(List.of(id(LEAF)));
    final PeerFilter block = PeerFilter.blockList(List.of(id(LEAF)));

    assertThat(PeerFilter.acceptAll().check(peer)).isNull();
    assertThat(allow.check(peer)).isNull();
    assertThat(PeerFilter.allowList(List.of(id(STATIC))).check(peer)).isEqualTo("Not on the allow list");
    assertThat(block.check(peer)).isEqualTo("On the block list");
    assertThat(PeerFilter.allOf().check(peer)).isNull();
    assertThat(PeerFilter.allOf(allow, block).check(peer)).isEqualTo("On the block list");
    assertThat(PeerFilter.anyOf().check(peer)).isNotNull();
    assertThat(PeerFilter.anyOf(block, allow).check(peer)).isNull();
    assertThat(PeerFilter.anyOf(block, PeerFilter.trustMark("x")).check(peer))
        .contains("On the block list").contains("[x]");
    assertThat(PeerFilter.not(block, "Blocked").check(peer)).isNull();
    assertThat(PeerFilter.not(allow, "Allowed").check(peer)).isEqualTo("Allowed");
    assertThat(PeerFilter.trustMarks(List.of(List.of("x", TYPE))).check(peer)).isNull();
    assertThat(PeerFilter.trustMarks(List.of(List.of("x", TYPE), List.of("y"))).check(peer)).isNotNull();
    assertThatThrownBy(() -> PeerFilter.trustMarks(List.of(List.of()))).isInstanceOf(IllegalArgumentException.class);

    assertThat(PeerFilter.under(id(TA)).check(peer)).contains("no trust chain");
    final PeerRecord federationPeer = TestPeers.valid(TestPeers.resolveLocally(this.federation), null);
    assertThat(PeerFilter.under(id(TA)).check(federationPeer)).isNull();
    assertThat(PeerFilter.under(id("https://im.example.com")).check(federationPeer)).isNotNull();
  }

  private static ResolvedMetadata rp(final Map<String, Object> parameters) {
    final Map<String, Object> metadata = new LinkedHashMap<>(parameters);
    metadata.put("client_name", "Static");
    return ResolvedMetadata.of(Map.of(RP.getValue(), metadata));
  }

  @Test
  void validation() {
    assertThatThrownBy(() -> new PeerValidation(false, null, null, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new PeerValidation(true, "reason", null, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new PeerValidation(true, null, null, NOW))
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
