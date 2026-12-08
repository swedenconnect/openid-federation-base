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
package se.swedenconnect.oidf.base.trust.resolution;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.event.ResolverKeysChangedEvent;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;

/**
 * Test cases for {@link ResolverTrustManager}.
 *
 * @author Martin Lindström
 */
class ResolverTrustManagerTest {

  private static final String TA = "https://ta.example.com";

  private static final String TA2 = "https://ta2.example.com";

  private static final String RESOLVER = "https://resolver.example.com";

  private static final String LEAF = "https://rp.example.com";

  private final TestFederation federation = new TestFederation().subordinate(TA, RESOLVER).subordinate(TA, LEAF);

  @Test
  void resolverIsTrustedEntity() throws Exception {
    final ResolverTrustManager manager = this.manager(CLOCK);
    final ResolveResponseJwt response = this.response(TA, null, null);
    final int calls = this.federation.calls().size();
    assertThatNoException().isThrownBy(() -> manager.verify(response, id(TA), id(TA), this.trust()));
    assertThat(this.federation.calls()).hasSize(calls);
  }

  @Test
  void trustedEntityRollsOverItsKey() {
    final ResolverTrustManager manager = this.manager(CLOCK);
    final EntityTrust trust = this.trust();
    final String newKid = this.federation.addUpcomingKey(TA);
    assertThatNoException().isThrownBy(() -> manager.verify(this.response(TA, null, newKid), id(TA), id(TA), trust));
    assertThat(this.federation.calls()).contains("ec " + TA);
  }

  @Test
  void configuredResolver() throws Exception {
    final ResolverTrustManager manager = new ResolverTrustManager(this.federation,
        List.of(this.federation.trusted(RESOLVER)), null, CLOCK);
    final ResolveResponseJwt response = this.response(RESOLVER, null, null);
    final int calls = this.federation.calls().size();
    assertThatNoException().isThrownBy(() -> manager.verify(response, id(RESOLVER), id(TA), this.trust()));
    assertThat(this.federation.calls()).hasSize(calls);

    final String newKid = this.federation.addUpcomingKey(RESOLVER);
    assertThatNoException().isThrownBy(
        () -> manager.verify(this.response(RESOLVER, null, newKid), id(RESOLVER), id(TA), this.trust()));
    assertThat(this.federation.calls()).contains("ec " + RESOLVER);
  }

  @Test
  void keysFromHeaderChain() throws Exception {
    final ResolverTrustManager manager = this.manager(CLOCK);
    final ResolveResponseJwt response = this.response(RESOLVER, this.resolverChain(), null);
    final int calls = this.federation.calls().size();
    assertThatNoException().isThrownBy(() -> manager.verify(response, id(RESOLVER), id(TA), this.trust()));
    assertThat(this.federation.calls()).hasSize(calls);
    assertThat(manager.getFoundKeys()).containsOnlyKeys(id(RESOLVER));
    assertThat(manager.getFoundKeys().get(id(RESOLVER)).source())
        .isEqualTo(ResolverKeysChangedEvent.Source.HEADER_CHAIN);
  }

  @Test
  void headerChainToAnotherTrustAnchorIsNotUsed() throws Exception {
    final ResolverTrustManager manager = this.manager(CLOCK);
    final ResolveResponseJwt response = this.response(RESOLVER, this.resolverChain(), null);
    final int calls = this.federation.calls().size();
    assertThatNoException().isThrownBy(() -> manager.verify(response, id(RESOLVER), id(TA2), this.trust()));
    assertThat(this.federation.calls().subList(calls, this.federation.calls().size()))
        .contains("fetch " + TA + " " + RESOLVER);
  }

  @Test
  void keysFromBuiltChain() throws Exception {
    final ResolverTrustManager manager = this.manager(CLOCK);
    manager.verify(this.response(RESOLVER, null, null), id(RESOLVER), id(TA), this.trust());
    assertThat(this.federation.calls()).contains("fetch " + TA + " " + RESOLVER);
    assertThat(manager.getFoundKeys().get(id(RESOLVER)).source())
        .isEqualTo(ResolverKeysChangedEvent.Source.TRUST_CHAIN);
    assertThat(manager.getFoundKeys().get(id(RESOLVER)).keys().getKeys()).isNotEmpty();

    final ResolveResponseJwt second = this.response(RESOLVER, null, null);
    final int calls = this.federation.calls().size();
    manager.verify(second, id(RESOLVER), id(TA), this.trust());
    assertThat(this.federation.calls()).hasSize(calls);
  }

  @Test
  void unknownKidBuildsChainEachTime() throws Exception {
    final ResolverTrustManager manager = this.manager(CLOCK);
    manager.verify(this.response(RESOLVER, null, null), id(RESOLVER), id(TA), this.trust());
    for (int i = 0; i < 2; i++) {
      final ResolveResponseJwt unknown = this.response(RESOLVER, null, "unknown");
      final int calls = this.federation.calls().size();
      assertThatThrownBy(() -> manager.verify(unknown, id(RESOLVER), id(TA), this.trust()))
          .isInstanceOf(FederationValidationException.class).hasMessageContaining("unknown");
      assertThat(this.federation.calls().subList(calls, this.federation.calls().size()))
          .contains("fetch " + TA + " " + RESOLVER);
    }
  }

  @Test
  void chainKeysExpireWithTheChain() throws Exception {
    final MovableClock clock = new MovableClock(NOW);
    final ResolverTrustManager manager = this.manager(ClockSettings.defaults().withClock(clock));
    manager.verify(this.response(RESOLVER, null, null), id(RESOLVER), id(TA), this.trust());

    clock.now = NOW.plus(Duration.ofDays(8));
    this.federation.clock(ClockSettings.defaults().withClock(Clock.fixed(clock.now, ZoneOffset.UTC)));
    final ResolveResponseJwt later = this.response(RESOLVER, null, null);
    final int calls = this.federation.calls().size();
    manager.verify(later, id(RESOLVER), id(TA), this.trust());
    assertThat(this.federation.calls().subList(calls, this.federation.calls().size()))
        .contains("fetch " + TA + " " + RESOLVER);
  }

  @Test
  void loadKeys() throws Exception {
    final ResolverTrustManager manager = this.manager(CLOCK);
    final int calls = this.federation.calls().size();
    manager.loadKeys(id(TA), this.trust());
    assertThat(this.federation.calls()).hasSize(calls);

    manager.loadKeys(id(RESOLVER), this.trust());
    assertThat(this.federation.calls()).contains("fetch " + TA + " " + RESOLVER);
    final ResolveResponseJwt response = this.response(RESOLVER, null, null);
    final int loaded = this.federation.calls().size();
    manager.verify(response, id(RESOLVER), id(TA), this.trust());
    assertThat(this.federation.calls()).hasSize(loaded);

    assertThatThrownBy(() -> manager.loadKeys(id("https://unknown.example.com"), this.trust()))
        .isInstanceOf(FederationValidationException.class);
  }

  @Test
  void resolverConfiguredTwice() {
    assertThatThrownBy(() -> new ResolverTrustManager(this.federation,
        List.of(this.federation.trusted(RESOLVER), this.federation.trusted(RESOLVER)), null, null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private ResolverTrustManager manager(final ClockSettings clockSettings) {
    return new ResolverTrustManager(this.federation, null, null, clockSettings);
  }

  private EntityTrust trust() {
    return EntityTrust.of("test", this.federation.trusted(TA));
  }

  private List<String> resolverChain() throws Exception {
    return List.of(this.federation.entityConfiguration(id(RESOLVER), null).serialize(),
        this.federation.fetch(id(TA), id(RESOLVER)).serialize(),
        this.federation.entityConfiguration(id(TA), null).serialize());
  }

  private ResolveResponseJwt response(final String issuer, final @Nullable List<String> headerChain,
      final @Nullable String kid) throws Exception {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", issuer);
    claims.put("sub", LEAF);
    claims.put("iat", NOW.getEpochSecond());
    claims.put("exp", NOW.plus(Duration.ofDays(30)).getEpochSecond());
    claims.put("metadata", Map.of("federation_entity", Map.of("organization_name", "Leaf")));
    claims.put("trust_chain", List.of(this.federation.entityConfiguration(id(LEAF), null).serialize(),
        this.federation.fetch(id(TA), id(LEAF)).serialize(),
        this.federation.entityConfiguration(id(TA), null).serialize()));
    final Map<String, Object> header = new LinkedHashMap<>();
    if (headerChain != null) {
      header.put("trust_chain", headerChain);
    }
    return ResolveResponseJwt.parse(this.federation.signJwt(issuer, ResolveResponseJwt.TYPE, claims, header, kid));
  }

  /**
   * A clock whose time can be changed.
   */
  private static final class MovableClock extends Clock {

    private Instant now;

    MovableClock(final Instant now) {
      this.now = now;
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
