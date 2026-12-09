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
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.keys.EntityJwks;
import se.swedenconnect.oidf.base.keys.JwksRepresentation;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.peer.TestPeers.TestData;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;

import java.net.URI;
import java.text.ParseException;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.LEAF;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TA;
import static se.swedenconnect.oidf.base.trust.peer.TestPeers.TYPE;

/**
 * Test cases for {@link PeerRecordSerializer}.
 *
 * @author Martin Lindström
 */
class PeerRecordSerializerTest {

  /** A codec that writes the text in upper case. */
  private static final PeerDataCodec CODEC = new PeerDataCodec() {
    @Override
    public @NonNull String encode(final @NonNull PeerData data) {
      return ((TestData) data).value().toUpperCase();
    }

    @Override
    public @NonNull PeerData decode(final @NonNull String text) {
      return new TestData(text.toLowerCase());
    }
  };

  private static final EntityJwks KEYS = new EntityJwks(new JWKSet(TestJwksFetcher.key("rp-1")),
      JwksRepresentation.JWKS_URI, URI.create(LEAF + "/jwks.json"), NOW);

  private final TestFederation federation = TestPeers.federation();

  private final PeerRecordSerializer serializer = new PeerRecordSerializer(CODEC);

  @Test
  void locallyResolvedPeer() throws Exception {
    final ResolvedEntity resolved = TestPeers.resolveLocally(this.federation);
    final TrustMarkJwt fetched = this.federation.issueTrustMark(TA, LEAF, "https://ta.example.com/tm/fetched", null);
    final PeerRecord base = TestPeers.valid(resolved, new TestData("data"));
    final List<HeldTrustMark> trustMarks = List.of(base.getTrustMarks().getFirst().withStatusTime(NOW),
        TestPeers.held(fetched, true));
    final PeerRecord peer = new PeerRecord(base.getEntityId(), PeerState.VALID, base.getSource(),
        TestPeers.metadata("Changed by a plugin"), KEYS, Set.of("https://example.com/local"), resolved, trustMarks,
        Map.of("https://ta.example.com/tm/missing", NOW), NOW, base.getExpirationTime(), base.getRemovalTime(),
        null, null, null, NOW.minusSeconds(60), new TestData("data"));

    final PeerRecord read = this.serializer.parse(this.serializer.serialize(peer));
    assertThat(read.getEntityId()).isEqualTo(id(LEAF));
    assertThat(read.getState()).isEqualTo(PeerState.VALID);
    assertThat(read.getSource()).isEqualTo(PeerRecord.FEDERATION_SOURCE);
    assertThat(Objects.requireNonNull(read.getMetadata()).getMetadata())
        .isEqualTo(TestPeers.metadata("Changed by a plugin").getMetadata());
    assertThat(read.getAssignedTrustMarkTypes()).containsExactly("https://example.com/local");
    final EntityJwks keys = Objects.requireNonNull(read.getKeys());
    assertThat(keys.hasKey("rp-1")).isTrue();
    assertThat(keys.getUri()).isEqualTo(KEYS.getUri());
    assertThat(keys.getObtained()).isEqualTo(NOW);
    final ResolvedEntity readResolved = Objects.requireNonNull(read.getResolvedEntity());
    assertThat(readResolved.getResolveResponse()).isNull();
    assertThat(readResolved.getTrustChain().getStatements()).hasSameSizeAs(resolved.getTrustChain().getStatements());
    assertThat(readResolved.getMetadata().getMetadata()).isEqualTo(resolved.getMetadata().getMetadata());
    assertThat(readResolved.getTrustMarks()).extracting(TrustMarkJwt::serialize)
        .containsExactlyElementsOf(resolved.getTrustMarks().stream().map(TrustMarkJwt::serialize).toList());
    assertThat(read.getTrustMarks()).hasSize(2);
    assertThat(read.getTrustMarks().get(0).getStatusTime()).isEqualTo(NOW);
    assertThat(read.getTrustMarks().get(1).isFetched()).isTrue();
    assertThat(read.getMissingTrustMarkTypes()).containsEntry("https://ta.example.com/tm/missing", NOW);
    assertThat(read.getResolvedAt()).isEqualTo(NOW);
    assertThat(read.getExpirationTime()).isEqualTo(peer.getExpirationTime());
    assertThat(read.getRemovalTime()).isEqualTo(peer.getRemovalTime());
    assertThat(read.getRetainedSince()).isEqualTo(NOW.minusSeconds(60));
    assertThat(read.getData()).isEqualTo(new TestData("data"));
  }

  @Test
  void peerResolvedByResolver() throws Exception {
    final ResolvedEntity resolved = TestPeers.resolvedByResolver(this.federation);
    final PeerRecord read = this.serializer.parse(this.serializer.serialize(TestPeers.valid(resolved, null)));
    final ResolvedEntity readResolved = Objects.requireNonNull(read.getResolvedEntity());
    assertThat(Objects.requireNonNull(readResolved.getResolveResponse()).serialize())
        .isEqualTo(Objects.requireNonNull(resolved.getResolveResponse()).serialize());
    assertThat(read.getData()).isNull();
    assertThat(read.getKeys()).isNull();
  }

  @Test
  void otherStates() throws Exception {
    final PeerRecord notFound = this.serializer.parse(
        this.serializer.serialize(TestPeers.notFound(id(LEAF), NOW.plusSeconds(300))));
    assertThat(notFound.getState()).isEqualTo(PeerState.NOT_FOUND);
    assertThat(notFound.getRemovalTime()).isEqualTo(NOW.plusSeconds(300));
    assertThat(notFound.getMetadata()).isNull();

    final PeerRecord rejected =
        this.serializer.parse(this.serializer.serialize(TestPeers.rejected(id(LEAF), NOW)));
    assertThat(rejected.getReason()).isEqualTo("Not on the allow list");

    final PeerRecord invalid = new PeerRecord(id(LEAF), PeerState.INVALID, "static",
        TestPeers.metadata("Static"), null, Set.of(TYPE), null, List.of(), Map.of(), null, null, null, "Broken",
        null, NOW.plusSeconds(60), null, null);
    final PeerRecord readInvalid = this.serializer.parse(this.serializer.serialize(invalid));
    assertThat(readInvalid.getRecheckTime()).isEqualTo(NOW.plusSeconds(60));
    assertThat(readInvalid.getSource()).isEqualTo("static");
    assertThat(readInvalid.getErrorCode()).isNull();

    final PeerRecord withCode = new PeerRecord(id(LEAF), PeerState.INVALID, "static",
        TestPeers.metadata("Static"), null, Set.of(TYPE), null, List.of(), Map.of(), null, null, null, "Broken",
        ErrorCodes.INVALID_JWKS, null, null, null);
    assertThat(this.serializer.parse(this.serializer.serialize(withCode)).getErrorCode())
        .isEqualTo(ErrorCodes.INVALID_JWKS);
  }

  @Test
  void dataNeedsCodec() throws Exception {
    final PeerRecordSerializer withoutCodec = new PeerRecordSerializer(null);
    final PeerRecord withData = TestPeers.valid(TestPeers.resolveLocally(this.federation), new TestData("data"));
    assertThatThrownBy(() -> withoutCodec.serialize(withData)).isInstanceOf(IllegalStateException.class);
    final String json = this.serializer.serialize(withData);
    assertThatThrownBy(() -> withoutCodec.parse(json)).isInstanceOf(ParseException.class);
  }

  @Test
  void invalidRecords() {
    for (final String json : List.of("{}", "{\"entity_id\":\"" + LEAF + "\",\"state\":\"VALID\",\"source\":\"x\"}",
        "{\"entity_id\":\"" + LEAF + "\",\"state\":\"UNKNOWN\",\"source\":\"x\"}",
        "{\"entity_id\":\"" + LEAF + "\",\"state\":\"NOT_FOUND\",\"source\":\"x\",\"resolved\":"
            + "{\"resolve_response\":\"a.b.c\"}}",
        "{\"entity_id\":\"" + LEAF + "\",\"state\":\"NOT_FOUND\",\"source\":\"x\",\"trust_marks\":"
            + "[{\"trust_mark\":\"a.b.c\"}]}",
        "{\"entity_id\":\"" + LEAF + "\",\"state\":\"NOT_FOUND\",\"source\":\"x\",\"resolved\":{}}",
        "not json")) {
      assertThatThrownBy(() -> this.serializer.parse(json)).as(json).isInstanceOf(ParseException.class);
    }
  }

  @Test
  void trustMarkWithoutStatus() throws Exception {
    final ResolvedEntity resolved = TestPeers.resolveLocally(this.federation);
    final PeerRecord read = this.serializer.parse(this.serializer.serialize(TestPeers.valid(resolved, null)));
    assertThat(read.getTrustMarks()).hasSize(1);
    assertThat(read.getTrustMarks().getFirst().getStatusTime()).isNull();
    assertThat(read.getTrustMarkTypes()).contains(TYPE);
  }

}
