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
package se.swedenconnect.oidf.base.trust;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.event.NoTrustChainEvent;
import se.swedenconnect.oidf.base.trust.event.NoTrustMarkIssuerEvent;
import se.swedenconnect.oidf.base.trust.event.ResolveResponseRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.ResolverCallFailedEvent;
import se.swedenconnect.oidf.base.trust.event.ResolverKeysChangedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustChainRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustChainRequestLimitEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkCallFailedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkStatusCallFailedEvent;
import se.swedenconnect.oidf.base.trust.resolution.EntityResolver;
import se.swedenconnect.oidf.base.trust.resolution.FederationResolverClient;
import se.swedenconnect.oidf.base.trust.resolution.ResolverTrustManager;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkCollector;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkFetchPolicy;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidationException;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidationStep;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;

/**
 * Test cases for the events of the trust chains, trust marks and federation resolvers.
 *
 * @author Martin Lindström
 */
class TrustEventsTest {

  private static final String TA = "https://ta.example.com";

  private static final String IM = "https://im.example.com";

  private static final String LEAF = "https://rp.example.com";

  private static final String TMI = "https://tmi.example.com";

  private static final String RESOLVER = "https://resolver.example.com";

  private static final String TYPE = "https://ta.example.com/tm/certified";

  private static final String OTHER_TYPE = "https://ta.example.com/tm/other";

  private final EventRecorder recorder = new EventRecorder();

  @Test
  void rejectedChains() throws Exception {
    final TestFederation federation = new TestFederation().subordinate(TA, IM).subordinate(IM, LEAF);
    final EntityTrust trust = EntityTrust.of("test", federation.trusted(TA));
    final TrustChain chain = this.chain(federation);
    final List<TrustChainValidationStep> steps = new ArrayList<>(TrustChainValidator.defaultSteps());
    steps.add((c, context) -> {
      throw new TrustChainValidationException(TrustErrorCodes.INVALID_TRUST_CHAIN, "profile");
    });
    final TrustChainValidator validator = new TrustChainValidator(TrustChainValidator.defaultSteps(),
        this.recorder.listeners(), CLOCK);

    assertThatThrownBy(() -> validator.validate(chain, EntityTrust.of("other", federation.trusted(IM))));
    assertThatThrownBy(() -> new TrustChainValidator(steps, this.recorder.listeners(), CLOCK).validate(chain, trust));
    federation.newKeys(TA);
    assertThatThrownBy(() -> validator.validate(chain, EntityTrust.of("test", federation.trusted(TA))));

    final TestFederation expired = new TestFederation().subordinate(TA, IM).subordinate(IM, LEAF);
    expired.expired(TA, IM);
    assertThatThrownBy(() -> validator.validate(this.chain(expired), EntityTrust.of("test", expired.trusted(TA))));
    final TestFederation critical = new TestFederation().subordinate(TA, IM).subordinate(IM, LEAF);
    critical.criticalClaim(LEAF, "https://example.com/claim");
    assertThatThrownBy(() -> validator.validate(this.chain(critical), EntityTrust.of("test", critical.trusted(TA))));

    assertThat(this.recorder.of(TrustChainRejectedEvent.class)).extracting(TrustChainRejectedEvent::getReason)
        .containsExactly(TrustChainRejectedEvent.Reason.UNTRUSTED_TRUST_ANCHOR, TrustChainRejectedEvent.Reason.OTHER,
            TrustChainRejectedEvent.Reason.SIGNATURE, TrustChainRejectedEvent.Reason.TIME,
            TrustChainRejectedEvent.Reason.CRITICAL_CLAIM);
    final TrustChainRejectedEvent first = this.recorder.of(TrustChainRejectedEvent.class).getFirst();
    assertThat(first.getName()).isEqualTo(TrustChainRejectedEvent.NAME);
    assertThat(first.getSubject()).isEqualTo(id(LEAF));
    assertThat(first.getTrustAnchor()).isEqualTo(id(TA));
    assertThat(first.getContext()).isEqualTo("other");
    assertThat(first.getMessage()).contains("not trusted");
    assertThat(first.getTime()).isEqualTo(NOW);
  }

  @Test
  void noChainAndRequestLimit() {
    final TestFederation federation = new TestFederation().subordinate(TA, IM).subordinate(IM, LEAF);
    final TrustChainBuilder builder = new TrustChainBuilder(federation, this.recorder.listeners(), CLOCK);
    assertThatThrownBy(() -> builder.build(id("https://unknown.example.com"), TrustChainBuildOptions.of(id(TA))));
    assertThatThrownBy(() -> builder.build(id(LEAF), TrustChainBuildOptions.of(id(TA)).withMaxRequests(1)));

    assertThat(this.recorder.of(TrustChainRequestLimitEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(TrustChainRequestLimitEvent.NAME);
      assertThat(e.getSubject()).isEqualTo(id(LEAF));
      assertThat(e.getTrustAnchors()).containsExactly(id(TA));
      assertThat(e.getChainsFound()).isZero();
    });
    assertThat(this.recorder.of(NoTrustChainEvent.class)).hasSize(2).satisfiesExactly(e -> {
      assertThat(e.getName()).isEqualTo(NoTrustChainEvent.NAME);
      assertThat(e.getSubject()).isEqualTo(id("https://unknown.example.com"));
      assertThat(e.getFailures()).isNotEmpty();
      assertThat(e.getTrustAnchors()).containsExactly(id(TA));
      assertThat(e.isRequestLimitReached()).isFalse();
    }, e -> assertThat(e.isRequestLimitReached()).isTrue());
  }

  @Test
  void rejectedTrustMarks() throws Exception {
    final TestFederation federation = this.trustMarkFederation();
    federation.issueExpiredTrustMark(TMI, LEAF, TYPE);
    federation.issueTrustMark("https://unknown.example.com", LEAF, TYPE, Duration.ofDays(30));
    federation.issueTrustMark(TMI, LEAF, OTHER_TYPE, Duration.ofDays(30));
    federation.status(federation.issueTrustMark(TMI, LEAF, TYPE, null), "revoked");
    this.collector(federation, null).collect(this.chain(federation), EntityTrust.of("test", federation.trusted(TA)));

    assertThat(this.recorder.of(TrustMarkRejectedEvent.class)).extracting(TrustMarkRejectedEvent::getReason)
        .containsExactlyInAnyOrder(TrustMarkRejectedEvent.Reason.INVALID,
            TrustMarkRejectedEvent.Reason.ISSUER_NOT_TRUSTED, TrustMarkRejectedEvent.Reason.ISSUER_NOT_ACCEPTED,
            TrustMarkRejectedEvent.Reason.NOT_ACTIVE);
    assertThat(this.recorder.of(TrustMarkRejectedEvent.class)).allSatisfy(e -> {
      assertThat(e.getName()).isEqualTo(TrustMarkRejectedEvent.NAME);
      assertThat(e.getSubject()).isEqualTo(id(LEAF));
      assertThat(e.isFetched()).isFalse();
      assertThat(e.getIssuer()).isNotNull();
      assertThat(e.getMessage()).isNotBlank();
    });
    assertThat(this.recorder.of(TrustMarkRejectedEvent.class))
        .filteredOn(e -> e.getReason() == TrustMarkRejectedEvent.Reason.ISSUER_NOT_ACCEPTED)
        .extracting(TrustMarkRejectedEvent::getTrustMarkType).containsExactly(OTHER_TYPE);
  }

  @Test
  void statusCallFailed() throws Exception {
    final TestFederation federation = this.trustMarkFederation();
    federation.issueTrustMark(TMI, LEAF, TYPE, null);
    federation.statusUnavailable(TMI);
    this.collector(federation, null).collect(this.chain(federation), EntityTrust.of("test", federation.trusted(TA)));

    assertThat(this.recorder.of(TrustMarkStatusCallFailedEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(TrustMarkStatusCallFailedEvent.NAME);
      assertThat(e.getSubject()).isEqualTo(id(LEAF));
      assertThat(e.getTrustMarkType()).isEqualTo(TYPE);
      assertThat(e.getIssuer()).isEqualTo(id(TMI));
      assertThat(e.getError()).isNotNull();
    });
    assertThat(this.recorder.of(TrustMarkRejectedEvent.class)).extracting(TrustMarkRejectedEvent::getReason)
        .containsExactly(TrustMarkRejectedEvent.Reason.STATUS_UNAVAILABLE);
  }

  @Test
  void trustMarkCallFailedAndNoIssuer() throws Exception {
    final TestFederation federation = new TestFederation() {
      @Override
      public @NonNull TrustMarkJwt trustMark(final @NonNull URI endpoint, final @NonNull String trustMarkType,
          final @NonNull EntityID subject) throws FederationFetchException {
        throw new FederationFetchException(FetchError.connectionError("down"));
      }
    };
    federation.subordinate(TA, IM).subordinate(IM, LEAF).subordinate(TA, TMI).trustMarkIssuers(TA, TYPE, TMI)
        .trustMarkEndpoint(TMI);
    final TrustMarkCollector collector = this.collector(federation, new TrustMarkFetchPolicy(List.of(
        new TrustMarkFetchPolicy.Entry(TYPE, null, null), new TrustMarkFetchPolicy.Entry(OTHER_TYPE, null, null))));
    assertThat(collector.collect(this.chain(federation), EntityTrust.of("test", federation.trusted(TA)))).isEmpty();

    assertThat(this.recorder.of(TrustMarkCallFailedEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(TrustMarkCallFailedEvent.NAME);
      assertThat(e.getSubject()).isEqualTo(id(LEAF));
      assertThat(e.getTrustMarkType()).isEqualTo(TYPE);
      assertThat(e.getIssuer()).isEqualTo(id(TMI));
      assertThat(e.getError().type()).isEqualTo(FetchError.Type.CONNECTION_ERROR);
    });
    assertThat(this.recorder.of(NoTrustMarkIssuerEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(NoTrustMarkIssuerEvent.NAME);
      assertThat(e.getTrustMarkType()).isEqualTo(OTHER_TYPE);
      assertThat(e.getTrustAnchor()).isEqualTo(id(TA));
    });
  }

  @Test
  void entityResolverPassesTheListeners() {
    final TestFederation federation = new TestFederation().subordinate(TA, IM).subordinate(IM, LEAF);
    final EntityResolver resolver = EntityResolver.builder(federation).clockSettings(CLOCK)
        .listeners(this.recorder.listeners()).build();
    assertThatThrownBy(() -> resolver.resolve(id("https://unknown.example.com"),
        EntityTrust.of("test", federation.trusted(TA))));
    assertThat(this.recorder.of(NoTrustChainEvent.class)).hasSize(1);
  }

  @Test
  void resolverEvents() throws Exception {
    final TestFederation federation = new TestFederation().subordinate(TA, RESOLVER).subordinate(TA, LEAF)
        .resolveEndpoint(RESOLVER);
    final EntityTrust trust = EntityTrust.of("test", federation.trusted(TA));
    final FederationResolverClient client = new FederationResolverClient(federation,
        new ResolverTrustManager(federation, null, null, this.recorder.listeners(), CLOCK));

    federation.resolveResponse(this.response(federation, RESOLVER, LEAF, null));
    client.resolve(id(RESOLVER), id(LEAF), id(TA), List.of(EntityType.OPENID_RELYING_PARTY), trust);
    client.resolve(id(RESOLVER), id(LEAF), id(TA), List.of(EntityType.OPENID_RELYING_PARTY), trust);
    assertThat(this.recorder.of(ResolverKeysChangedEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(ResolverKeysChangedEvent.NAME);
      assertThat(e.getResolver()).isEqualTo(id(RESOLVER));
      assertThat(e.getPreviousKeyIds()).isEmpty();
      assertThat(e.getKeyIds()).isNotEmpty();
      assertThat(e.getSource()).isNotNull();
    });

    federation.resolveResponse(this.response(federation, TA, LEAF, null));
    this.rejected(client, trust);
    federation.resolveResponse(this.response(federation, RESOLVER, IM, null));
    this.rejected(client, trust);
    federation.resolveResponse(this.response(federation, RESOLVER, LEAF, "unknown"));
    this.rejected(client, trust);
    assertThat(this.recorder.of(ResolveResponseRejectedEvent.class)).extracting(ResolveResponseRejectedEvent::getReason)
        .containsExactly(ResolveResponseRejectedEvent.Reason.ISSUER, ResolveResponseRejectedEvent.Reason.SUBJECT,
            ResolveResponseRejectedEvent.Reason.UNKNOWN_KEY);
    assertThat(this.recorder.of(ResolveResponseRejectedEvent.class))
        .extracting(ResolveResponseRejectedEvent::getErrorCode)
        .containsExactly(TrustErrorCodes.INVALID_RESOLVE_RESPONSE, TrustErrorCodes.INVALID_RESOLVE_RESPONSE,
            TrustErrorCodes.UNKNOWN_RESOLVER_KEY);
    assertThat(this.recorder.of(ResolveResponseRejectedEvent.class).getFirst()).satisfies(e -> {
      assertThat(e.getName()).isEqualTo(ResolveResponseRejectedEvent.NAME);
      assertThat(e.getResolver()).isEqualTo(id(RESOLVER));
      assertThat(e.getSubject()).isEqualTo(id(LEAF));
      assertThat(e.getTrustAnchor()).isEqualTo(id(TA));
      assertThat(e.getMessage()).isNotBlank();
    });

    federation.resolveResponse(null);
    this.rejected(client, trust);
    assertThat(this.recorder.of(ResolverCallFailedEvent.class)).isEmpty();
    federation.unavailable(RESOLVER);
    this.rejected(client, trust);
    assertThat(this.recorder.of(ResolverCallFailedEvent.class)).singleElement().satisfies(e -> {
      assertThat(e.getName()).isEqualTo(ResolverCallFailedEvent.NAME);
      assertThat(e.getResolver()).isEqualTo(id(RESOLVER));
      assertThat(e.getError()).isNotNull();
    });
  }

  private void rejected(final FederationResolverClient client, final EntityTrust trust) {
    assertThatThrownBy(() -> client.resolve(id(RESOLVER), id(LEAF), id(TA), List.of(EntityType.OPENID_RELYING_PARTY),
        trust));
  }

  private String response(final TestFederation federation, final String issuer, final String subject,
      final String kid) throws Exception {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", issuer);
    claims.put("sub", subject);
    claims.put("iat", NOW.getEpochSecond());
    claims.put("exp", NOW.plus(Duration.ofHours(1)).getEpochSecond());
    claims.put("metadata", Map.of("openid_relying_party", Map.of("client_name", "Resolved")));
    claims.put("trust_chain", List.of(federation.entityConfiguration(id(LEAF), null).serialize(),
        federation.fetch(id(TA), id(LEAF)).serialize(), federation.entityConfiguration(id(TA), null).serialize()));
    return federation.signJwt(issuer.equals(TA) ? TA : RESOLVER, ResolveResponseJwt.TYPE, claims, Map.of(), kid);
  }

  private TestFederation trustMarkFederation() {
    return new TestFederation().subordinate(TA, IM).subordinate(IM, LEAF).subordinate(TA, TMI).statusEndpoint(TMI)
        .trustMarkIssuers(TA, TYPE, TMI);
  }

  private TrustMarkCollector collector(final TestFederation federation, final TrustMarkFetchPolicy fetchPolicy) {
    return new TrustMarkCollector(federation, null, null, null, fetchPolicy, this.recorder.listeners(), CLOCK);
  }

  private TrustChain chain(final TestFederation federation) throws Exception {
    return new TrustChain(federation.entityConfiguration(id(LEAF), null),
        List.of(federation.fetch(id(IM), id(LEAF)), federation.fetch(id(TA), id(IM))),
        federation.entityConfiguration(id(TA), null));
  }

}
