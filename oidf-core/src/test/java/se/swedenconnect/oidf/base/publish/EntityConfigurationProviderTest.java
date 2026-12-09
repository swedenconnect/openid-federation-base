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
package se.swedenconnect.oidf.base.publish;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.builder.EntityConfigurationBuilder;
import se.swedenconnect.oidf.base.builder.TrustMarkBuilder;
import se.swedenconnect.oidf.base.cache.MutableClock;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.event.EntityConfigurationIssuedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationIssuedEvent.Reason;
import se.swedenconnect.oidf.base.event.EntityConfigurationListener;
import se.swedenconnect.oidf.base.event.EntityConfigurationSigningFailedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationTrustMarkFailedEvent;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;

/**
 * Test cases for {@link EntityConfigurationProvider}.
 *
 * @author Martin Lindström
 */
class EntityConfigurationProviderTest {

  static final Instant NOW = Instant.parse("2026-11-25T12:00:00Z");

  static final EntityID RP = new EntityID("https://rp.example.com");

  static final EntityID IM = new EntityID("https://im.example.com");

  static final EntityID TMI = new EntityID("https://tmi.example.com");

  static final String TYPE = "https://ta.example.com/tm/certified";

  static final Duration DAY = Duration.ofDays(1);

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final FederationClient client = Mockito.mock(FederationClient.class);

  private final CredentialFederationEntityKeys tmiKeys = this.keys(ec("tmi-1"));

  private final FederationListeners listeners = new FederationListeners();

  private final List<FederationEvent> events = new CopyOnWriteArrayList<>();

  private Duration trustMarkLifetime = Duration.ofDays(10);

  @BeforeEach
  void setUp() throws Exception {
    this.listeners.add(EntityConfigurationListener.class, new EntityConfigurationListener() {
      @Override
      public void onEntityConfigurationIssued(final @NonNull EntityConfigurationIssuedEvent event) {
        EntityConfigurationProviderTest.this.events.add(event);
      }

      @Override
      public void onEntityConfigurationSigningFailed(final @NonNull EntityConfigurationSigningFailedEvent event) {
        EntityConfigurationProviderTest.this.events.add(event);
      }

      @Override
      public void onEntityConfigurationTrustMarkFailed(final @NonNull EntityConfigurationTrustMarkFailedEvent event) {
        EntityConfigurationProviderTest.this.events.add(event);
      }
    });
    when(this.client.entityConfiguration(TMI)).thenAnswer(i -> this.tmiConfiguration());
    when(this.client.trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP))).thenAnswer(i -> this.issueTrustMark());
  }

  @Test
  void firstSigning() throws Exception {
    final CredentialFederationEntityKeys keys = this.keys(ec("rp-1"));
    final EntityConfigurationProvider provider = this.builder(keys)
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, null, null))
        .federationClient(this.client)
        .build();
    assertThat(provider.getEntityId()).isEqualTo(RP);

    final EntityConfigurationJwt ec = provider.get();
    new FederationJwtVerifier(this.clockSettings).verifyEntityConfiguration(ec);
    assertThat(ec.getKeyId()).isEqualTo("rp-1");
    assertThat(ec.getIssueTime()).isEqualTo(NOW);
    assertThat(ec.getExpirationTime()).isEqualTo(NOW.plus(Duration.ofDays(7)));
    assertThat(ec.getClaimsSet().getAuthorityHints()).containsExactly(IM);
    assertThat(ec.getClaimsSet().getMetadata("federation_entity")).isEqualTo(Map.of("organization_name", "RP"));
    assertThat(ec.getTrustMarks()).singleElement().extracting(TrustMarkJwt::getTrustMarkType).isEqualTo(TYPE);
    assertThat(this.signedEvents()).singleElement().satisfies(e -> {
      assertThat(e.getReasons()).containsExactly(Reason.FIRST_SIGNING);
      assertThat(e.getEntityId()).isEqualTo(RP);
      assertThat(e.getIssueTime()).isEqualTo(NOW);
      assertThat(e.getExpirationTime()).isEqualTo(ec.getExpirationTime());
    });

    this.clock.advance(Duration.ofHours(1));
    assertThat(provider.get()).isSameAs(ec);
    verify(this.client, times(1)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));
  }

  @Test
  void signsAgainAtHalfTheLifetimeByDefault() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1"))).lifetime(DAY).build();
    final EntityConfigurationJwt first = provider.get();
    this.clock.advance(Duration.ofHours(12).minusSeconds(1));
    assertThat(provider.get()).isSameAs(first);
    this.clock.advance(Duration.ofSeconds(1));
    final EntityConfigurationJwt second = provider.get();
    assertThat(second).isNotSameAs(first);
    assertThat(second.getExpirationTime()).isEqualTo(NOW.plus(Duration.ofHours(36)));
    assertThat(this.signedEvents().getLast().getReasons()).containsExactly(Reason.RENEWAL_DUE);
  }

  @Test
  void renewalAtEarlierOfIntervalAndFactor() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1"))).lifetime(DAY)
        .renewalInterval(Duration.ofHours(2)).renewalFactor(0.75).build();
    final EntityConfigurationJwt first = provider.get();
    this.clock.advance(Duration.ofHours(2));
    assertThat(provider.get()).isNotSameAs(first);

    final EntityConfigurationProvider byFactor = this.builder(this.keys(ec("rp-1"))).lifetime(DAY)
        .renewalInterval(Duration.ofHours(20)).renewalFactor(0.25).build();
    final EntityConfigurationJwt other = byFactor.get();
    this.clock.advance(Duration.ofHours(6));
    assertThat(byFactor.get()).isNotSameAs(other);

    final EntityConfigurationProvider byInterval = this.builder(this.keys(ec("rp-1"))).lifetime(DAY)
        .renewalInterval(Duration.ofHours(20)).build();
    final EntityConfigurationJwt third = byInterval.get();
    this.clock.advance(Duration.ofHours(19));
    assertThat(byInterval.get()).isSameAs(third);
    this.clock.advance(Duration.ofHours(1));
    assertThat(byInterval.get()).isNotSameAs(third);
  }

  @Test
  void templateReplaced() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1"))).build();
    final EntityConfigurationJwt first = provider.get();
    provider.update(new EntityConfigurationTemplate(RP, List.of(IM), null,
        Map.of(EntityType.FEDERATION_ENTITY, Map.of("organization_name", "New name")), null, null, null, null));
    final EntityConfigurationJwt second = provider.get();
    assertThat(second).isNotSameAs(first);
    assertThat(second.getClaimsSet().getMetadata("federation_entity")).containsEntry("organization_name", "New name");
    assertThat(this.signedEvents().getLast().getReasons()).containsExactly(Reason.TEMPLATE_REPLACED);

    assertThatThrownBy(() -> provider.update(new EntityConfigurationTemplate(IM, null, null, null, null, null, null,
        null))).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void plannedKeyRotation() throws Exception {
    final PkiCredential old = ec("old", NOW.minus(Duration.ofDays(30)), NOW.plus(Duration.ofDays(9)));
    final PkiCredential next = ec("next", NOW.plus(Duration.ofDays(8)), NOW.plus(Duration.ofDays(365)));
    final EntityConfigurationProvider provider = this.builder(this.keys(old, next)).lifetime(Duration.ofDays(30))
        .build();

    final EntityConfigurationJwt first = provider.get();
    assertThat(first.getKeyId()).isEqualTo("old");
    assertThat(first.getJwks().getKeys()).extracting(JWK::getKeyID).containsExactlyInAnyOrder("old", "next");

    this.clock.advance(Duration.ofDays(8));
    final EntityConfigurationJwt second = provider.get();
    assertThat(second.getKeyId()).isEqualTo("next");
    assertThat(second.getJwks().getKeys()).extracting(JWK::getKeyID).containsExactlyInAnyOrder("old", "next");
    assertThat(this.signedEvents().getLast().getReasons()).containsExactly(Reason.KEYS_CHANGED);

    this.clock.advance(DAY.plusSeconds(1));
    final EntityConfigurationJwt third = provider.get();
    assertThat(third.getJwks().getKeys()).extracting(JWK::getKeyID).containsExactly("next");
    assertThat(this.signedEvents().getLast().getReasons()).containsExactly(Reason.KEYS_CHANGED);
  }

  @Test
  void keysReplaced() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1"))).build();
    final EntityConfigurationJwt first = provider.get();
    provider.update(this.keys(ec("rp-2")));
    final EntityConfigurationJwt second = provider.get();
    assertThat(second).isNotSameAs(first);
    assertThat(second.getKeyId()).isEqualTo("rp-2");
    assertThat(this.signedEvents().getLast().getReasons()).contains(Reason.KEYS_CHANGED);
  }

  @Test
  void trustMarkRefreshedByFactor() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1"))).lifetime(Duration.ofDays(30))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, null, 0.5))
        .federationClient(this.client)
        .build();
    final EntityConfigurationJwt first = provider.get();

    this.clock.advance(Duration.ofDays(5).minusSeconds(1));
    provider.refresh();
    assertThat(provider.get()).isSameAs(first);
    verify(this.client, times(1)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));

    this.clock.advance(Duration.ofSeconds(1));
    final EntityConfigurationJwt second = provider.get();
    verify(this.client, times(2)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));
    assertThat(second).isNotSameAs(first);
    assertThat(this.signedEvents().getLast().getReasons()).containsExactly(Reason.TRUST_MARKS_CHANGED);
  }

  @Test
  void trustMarkRefreshedByInterval() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1")))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, Duration.ofHours(1), 0.5))
        .federationClient(this.client)
        .build();
    provider.get();
    this.clock.advance(Duration.ofHours(1));
    provider.get();
    verify(this.client, times(2)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));
  }

  @Test
  void trustMarkWithoutRefreshIsFetchedWhenExpired() throws Exception {
    this.trustMarkLifetime = DAY;
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1")))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, null, null))
        .federationClient(this.client)
        .build();
    provider.get();
    this.clock.advance(DAY.minusSeconds(1));
    provider.get();
    verify(this.client, times(1)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));
    this.clock.advance(Duration.ofSeconds(1));
    assertThat(provider.get().getTrustMarks()).hasSize(1);
    verify(this.client, times(2)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));
  }

  @Test
  void failedTrustMarkIsLeftOutAndRetried() throws Exception {
    when(this.client.trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP)))
        .thenThrow(new FederationFetchException(FetchError.connectionError("down")))
        .thenAnswer(i -> this.issueTrustMark());
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1")))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, null, null))
        .federationClient(this.client)
        .trustMarkRetryInterval(Duration.ofMinutes(10))
        .build();

    final EntityConfigurationJwt first = provider.get();
    assertThat(first.getTrustMarks()).isNull();
    assertThat(this.events).filteredOn(EntityConfigurationTrustMarkFailedEvent.class::isInstance)
        .singleElement()
        .satisfies(e -> {
          final EntityConfigurationTrustMarkFailedEvent event = (EntityConfigurationTrustMarkFailedEvent) e;
          assertThat(event.isKept()).isFalse();
          assertThat(event.getIssuer()).isEqualTo(TMI);
          assertThat(event.getTrustMarkType()).isEqualTo(TYPE);
          assertThat(event.getError().type()).isEqualTo(FetchError.Type.CONNECTION_ERROR);
          assertThat(event.getErrorCode()).isEqualTo(ErrorCodes.FETCH_CONNECTION_ERROR);
        });

    this.clock.advance(Duration.ofMinutes(9));
    assertThat(provider.get()).isSameAs(first);
    verify(this.client, times(1)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));

    this.clock.advance(Duration.ofMinutes(1));
    final EntityConfigurationJwt second = provider.get();
    assertThat(second.getTrustMarks()).hasSize(1);
    assertThat(this.signedEvents().getLast().getReasons()).containsExactly(Reason.TRUST_MARKS_CHANGED);
    assertThat(this.signedEvents().getLast().getEntityConfiguration()).isSameAs(second);
    assertThat(this.signedEvents().getLast().getEntityId()).isEqualTo(RP);
    assertThat(this.signedEvents().getLast().getExpirationTime()).isEqualTo(second.getExpirationTime());
  }

  @Test
  void validTrustMarkIsKeptWhenRefreshFails() throws Exception {
    this.trustMarkLifetime = Duration.ofHours(10);
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1")))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, Duration.ofHours(1), null))
        .federationClient(this.client)
        .build();
    final EntityConfigurationJwt first = provider.get();

    when(this.client.trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP))).thenAnswer(i -> this.issueTrustMark(IM));
    this.clock.advance(Duration.ofHours(1));
    assertThat(provider.get()).isSameAs(first);
    assertThat(this.events).filteredOn(EntityConfigurationTrustMarkFailedEvent.class::isInstance)
        .singleElement()
        .satisfies(e -> {
          final EntityConfigurationTrustMarkFailedEvent event = (EntityConfigurationTrustMarkFailedEvent) e;
          assertThat(event.isKept()).isTrue();
          assertThat(event.getError().type()).isEqualTo(FetchError.Type.INVALID_RESPONSE);
          assertThat(event.getErrorCode()).isEqualTo(ErrorCodes.INVALID_TRUST_MARK);
        });

    this.clock.advance(Duration.ofHours(9));
    final EntityConfigurationJwt second = provider.get();
    assertThat(second.getTrustMarks()).isNull();
    assertThat(this.signedEvents().getLast().getReasons()).contains(Reason.TRUST_MARKS_CHANGED);
  }

  @Test
  void signingFailureWithoutValidEntityConfiguration() {
    final EntityConfigurationProvider provider = this.builder(
        this.keys(ec("old", NOW.minus(Duration.ofDays(2)), NOW.minus(DAY)))).build();
    assertThatThrownBy(provider::get).isInstanceOf(FederationSigningException.class);
    assertThat(this.events).singleElement()
        .isInstanceOfSatisfying(EntityConfigurationSigningFailedEvent.class, e -> {
          assertThat(e.isLastServed()).isFalse();
          assertThat(e.getEntityId()).isEqualTo(RP);
          assertThat(e.getError()).isNotEmpty();
          assertThat(e.getErrorCode()).isEqualTo(ErrorCodes.SIGNING_FAILED);
        });
    provider.refresh();
    assertThat(this.events).hasSize(2);
  }

  @Test
  void lastEntityConfigurationIsServedWhenSigningFails() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1"))).lifetime(DAY).build();
    final EntityConfigurationJwt first = provider.get();
    provider.update(this.keys(ec("old", NOW.minus(Duration.ofDays(2)), NOW.minus(DAY))));
    assertThat(provider.get()).isSameAs(first);
    assertThat(this.events).last()
        .isInstanceOfSatisfying(EntityConfigurationSigningFailedEvent.class, e -> assertThat(e.isLastServed()).isTrue());

    this.clock.advance(DAY);
    assertThatThrownBy(provider::get).isInstanceOf(FederationSigningException.class);
  }

  @Test
  void refreshSignsWithoutGet() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1"))).build();
    provider.refresh();
    assertThat(this.signedEvents()).hasSize(1);
    provider.get();
    assertThat(this.signedEvents()).hasSize(1);
  }

  @Test
  void renewSignsAndFetchesAgain() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1")))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, null, null))
        .federationClient(this.client)
        .build();
    final EntityConfigurationJwt first = provider.get();
    verify(this.client, times(1)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));

    this.clock.advance(Duration.ofMinutes(1));
    provider.renew();
    verify(this.client, times(2)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));
    final EntityConfigurationJwt renewed = provider.get();
    assertThat(renewed).isNotSameAs(first);
    assertThat(renewed.getIssueTime()).isEqualTo(NOW.plus(Duration.ofMinutes(1)));
    assertThat(this.signedEvents().getLast().getReasons()).contains(Reason.RENEWAL_REQUESTED);
  }

  @Test
  void renewKeepsValidTrustMarkWhenFetchFails() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1")))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, null, null))
        .federationClient(this.client)
        .build();
    final TrustMarkJwt trustMark = Objects.requireNonNull(provider.get().getTrustMarks()).getFirst();
    when(this.client.trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP)))
        .thenThrow(new FederationFetchException(FetchError.connectionError("down")));
    provider.renew();
    assertThat(Objects.requireNonNull(provider.get().getTrustMarks()).getFirst().serialize())
        .isEqualTo(trustMark.serialize());
  }

  @Test
  void status() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1")))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, null, null))
        .federationClient(this.client)
        .build();
    final EntityConfigurationProvider.Status before = provider.getStatus();
    assertThat(before.entityConfiguration()).isNull();
    assertThat(before.signingFailure()).isNull();
    assertThat(before.trustMarks()).singleElement().satisfies(t -> {
      assertThat(t.issuer()).isEqualTo(TMI);
      assertThat(t.trustMarkType()).isEqualTo(TYPE);
      assertThat(t.trustMark()).isNull();
      assertThat(t.lastFetched()).isNull();
    });

    final EntityConfigurationJwt ec = provider.get();
    final EntityConfigurationProvider.Status after = provider.getStatus();
    assertThat(after.entityConfiguration()).isSameAs(ec);
    assertThat(after.trustMarks()).singleElement().satisfies(t -> {
      assertThat(t.trustMark()).isNotNull();
      assertThat(t.lastFetched()).isEqualTo(NOW);
      assertThat(t.lastFailure()).isNull();
    });

    when(this.client.trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP)))
        .thenThrow(new FederationFetchException(FetchError.connectionError("down")));
    provider.renew();
    assertThat(provider.getStatus().trustMarks()).singleElement().satisfies(t -> {
      assertThat(t.lastFailure()).isNotNull();
      assertThat(t.lastFailureTime()).isEqualTo(NOW);
      assertThat(t.trustMark()).isNotNull();
    });

    provider.update(this.keys(ec("old", NOW.minus(Duration.ofDays(2)), NOW.minus(DAY))));
    provider.refresh();
    assertThat(provider.getStatus().signingFailure()).isNotNull();
    assertThat(provider.getStatus().signingFailureTime()).isEqualTo(NOW);
  }

  @Test
  void callersDoNotWaitWhileThereIsAValidEntityConfiguration() throws Exception {
    final EntityConfigurationProvider provider = this.builder(this.keys(ec("rp-1")))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, Duration.ofHours(1), null))
        .federationClient(this.client)
        .build();
    final EntityConfigurationJwt first = provider.get();

    final CountDownLatch started = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    when(this.client.trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP))).thenAnswer(i -> {
      started.countDown();
      if (!release.await(5, TimeUnit.SECONDS)) {
        throw new IllegalStateException("Not released");
      }
      return this.issueTrustMark();
    });
    this.clock.advance(Duration.ofHours(1));
    final AtomicReference<EntityConfigurationJwt> fromWorker = new AtomicReference<>();
    final Thread worker = new Thread(() -> {
      try {
        fromWorker.set(provider.get());
      }
      catch (final FederationSigningException e) {
        throw new IllegalStateException(e);
      }
    });
    worker.start();
    assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();

    assertThat(provider.get()).isSameAs(first);
    provider.refresh();
    release.countDown();
    worker.join(5000);
    assertThat(fromWorker.get()).isNotSameAs(first);
    verify(this.client, times(2)).trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP));
  }

  @Test
  void invalidSettings() {
    final CredentialFederationEntityKeys keys = this.keys(ec("rp-1"));
    final EntityConfigurationTrustMark trustMark = new EntityConfigurationTrustMark(TMI, TYPE, null, null);
    assertThatThrownBy(() -> this.builder(keys).trustMark(trustMark).build())
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("client");
    assertThatThrownBy(() -> this.builder(keys).trustMark(trustMark).trustMark(trustMark)
        .federationClient(this.client).build()).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.builder(keys).lifetime(Duration.ZERO).build())
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.builder(keys).renewalFactor(1.0).build())
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.builder(keys).renewalInterval(Duration.ofSeconds(-1)).build())
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> this.builder(keys).trustMarkRetryInterval(Duration.ZERO).build())
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationTrustMark(TMI, " ", null, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationTrustMark(new EntityID("http://tmi.example.com"), TYPE, null,
        null)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationTrustMark(TMI, TYPE, Duration.ZERO, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationTrustMark(TMI, TYPE, null, 0.0))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private EntityConfigurationProvider.Builder builder(final CredentialFederationEntityKeys keys) {
    return EntityConfigurationProvider.builder(template(), keys)
        .listeners(this.listeners)
        .clockSettings(this.clockSettings);
  }

  static EntityConfigurationTemplate template() {
    return new EntityConfigurationTemplate(RP, List.of(IM), null,
        Map.of(EntityType.FEDERATION_ENTITY, Map.of("organization_name", "RP")), null, null, null, null);
  }

  private List<EntityConfigurationIssuedEvent> signedEvents() {
    return this.events.stream()
        .filter(EntityConfigurationIssuedEvent.class::isInstance)
        .map(EntityConfigurationIssuedEvent.class::cast)
        .toList();
  }

  private CredentialFederationEntityKeys keys(final PkiCredential... credentials) {
    return new CredentialFederationEntityKeys(new PkiCredentialCollection(List.of(credentials), this.clock));
  }

  private EntityConfigurationJwt tmiConfiguration() throws Exception {
    return new FederationStatementSigner(this.tmiKeys).sign(new EntityConfigurationBuilder(TMI)
        .clockSettings(this.clockSettings).jwks(this.tmiKeys.getJwkSet()).build());
  }

  private TrustMarkJwt issueTrustMark() throws Exception {
    return this.issueTrustMark(RP);
  }

  private TrustMarkJwt issueTrustMark(final EntityID subject) throws Exception {
    return new FederationStatementSigner(this.tmiKeys).sign(new TrustMarkBuilder(TMI, subject, TYPE)
        .clockSettings(this.clockSettings).lifetime(this.trustMarkLifetime).build());
  }

}
