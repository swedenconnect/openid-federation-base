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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.resolution.EntityResolver;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;

/**
 * Peer records for the tests of the peer registry.
 *
 * @author Martin Lindström
 */
public final class TestPeers {

  public static final String TA = "https://ta.example.com";

  public static final String RESOLVER = "https://resolver.example.com";

  public static final String LEAF = "https://rp.example.com";

  public static final String TYPE = "https://ta.example.com/tm/certified";

  /**
   * The application's data in the tests.
   *
   * @param value the value
   */
  public record TestData(String value) implements PeerData {

    /**
     * Gives the value of data that is a {@link TestData}.
     *
     * @param data the data, or {@code null}
     * @return the value, or {@code null}
     */
    public static @Nullable String value(final @Nullable PeerData data) {
      return data != null ? ((TestData) data).value() : null;
    }
  }

  /** A codec for {@link TestData} that writes the value as it is. */
  public static final PeerDataCodec CODEC = new PeerDataCodec() {
    @Override
    public @NonNull String encode(final @NonNull PeerData data) {
      return ((TestData) data).value();
    }

    @Override
    public @NonNull PeerData decode(final @NonNull String text) {
      return new TestData(text);
    }
  };

  private TestPeers() {
  }

  /**
   * A federation with a Trust Anchor, a resolver and a leaf holding a trust mark of {@link #TYPE} from the Trust
   * Anchor that lives 30 days.
   */
  public static TestFederation federation() {
    final TestFederation federation = new TestFederation().subordinate(TA, RESOLVER).subordinate(TA, LEAF)
        .entityType(LEAF, "openid_relying_party");
    federation.issueTrustMark(TA, LEAF, TYPE, Duration.ofDays(30));
    return federation;
  }

  /**
   * Resolves the leaf locally.
   */
  public static ResolvedEntity resolveLocally(final TestFederation federation) throws Exception {
    return new EntityResolver(federation, null, null, null, null, null, null, null, CLOCK)
        .resolve(id(LEAF), EntityTrust.of("test", federation.trusted(TA)));
  }

  /**
   * Makes a resolve response about the leaf, signed by the resolver.
   */
  public static ResolvedEntity resolvedByResolver(final TestFederation federation) throws Exception {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", RESOLVER);
    claims.put("sub", LEAF);
    claims.put("iat", NOW.getEpochSecond());
    claims.put("exp", NOW.plus(Duration.ofHours(1)).getEpochSecond());
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "Resolved")));
    claims.put("trust_chain", List.of(federation.entityConfiguration(id(LEAF), null).serialize(),
        federation.fetch(id(TA), id(LEAF)).serialize(), federation.entityConfiguration(id(TA), null).serialize()));
    return ResolvedEntity.of(ResolveResponseJwt.parse(
        federation.signJwt(RESOLVER, ResolveResponseJwt.TYPE, claims, Map.of(), null)));
  }

  /**
   * A valid federation peer for a resolved entity.
   */
  public static PeerRecord valid(final ResolvedEntity resolved, final @Nullable PeerData data) {
    final Instant exp = resolved.getTrustChain().getSubjectConfiguration().getExpirationTime();
    return new PeerRecord(resolved.getSubject(), PeerState.VALID, PeerRecord.FEDERATION_SOURCE,
        resolved.getMetadata(), null, Set.of("https://example.com/local"), resolved,
        resolved.getTrustMarks().stream().map(t -> new HeldTrustMark(t, false, null)).toList(),
        Map.of(), NOW, exp, exp, null, null, null, null, data);
  }

  /**
   * A not-found record that may be removed at the given time.
   */
  public static PeerRecord notFound(final EntityID entityId, final Instant removalTime) {
    return new PeerRecord(entityId, PeerState.NOT_FOUND, PeerRecord.FEDERATION_SOURCE, null, null, Set.of(), null,
        List.of(), Map.of(), NOW, null, removalTime, null, null, null, null, null);
  }

  /**
   * A rejected record.
   */
  public static PeerRecord rejected(final EntityID entityId, final Instant removalTime) {
    return new PeerRecord(entityId, PeerState.REJECTED, PeerRecord.FEDERATION_SOURCE, null, null, Set.of(), null,
        List.of(), Map.of(), NOW, null, removalTime, "Not on the allow list", null, null, null, null);
  }

  /**
   * Gives a record that the test knows is there.
   */
  public static PeerRecord nonNull(final @Nullable PeerRecord peer) {
    return Objects.requireNonNull(peer);
  }

  /**
   * A held trust mark.
   */
  public static HeldTrustMark held(final TrustMarkJwt trustMark, final boolean fetched) {
    return new HeldTrustMark(trustMark, fetched, null);
  }

  /**
   * Metadata with a client name.
   */
  public static ResolvedMetadata metadata(final String clientName) {
    return ResolvedMetadata.of(Map.of("openid_relying_party", Map.of("client_name", clientName)));
  }

  /**
   * A clock that stands still until it is moved forward.
   */
  public static final class MovableClock extends Clock {

    private Instant now = NOW;

    public void advance(final Duration duration) {
      this.now = this.now.plus(duration);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(final ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return this.now;
    }
  }

}
