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
package se.swedenconnect.oidf.base.client;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.builder.EntityConfigurationBuilder;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.builder.TrustMarkBuilder;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TestJwts;
import se.swedenconnect.oidf.base.model.TrustMarkDelegationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.keys.TestCredentials.keys;

/**
 * Test cases for {@link TrustMarkFetcher}.
 *
 * @author Martin Lindström
 */
class TrustMarkFetcherTest {

  private static final Instant NOW = Instant.parse("2026-11-25T12:00:00Z");

  private static final ClockSettings CLOCK = clock(NOW);

  private static final EntityID TMI = new EntityID("https://tmi.example.com");

  private static final EntityID LEAF = new EntityID("https://rp.example.com");

  private static final EntityID TA = new EntityID("https://ta.example.com");

  private static final String TYPE = "https://ta.example.com/tm/certified";

  private final CredentialFederationEntityKeys tmiKeys = keys(NOW, ec("tmi-1"));

  private final FederationClient client = Mockito.mock(FederationClient.class);

  private final TrustMarkFetcher fetcher = new TrustMarkFetcher(this.client, CLOCK);

  private EntityConfigurationJwt tmiConfiguration;

  @BeforeEach
  void setUp() throws Exception {
    this.tmiConfiguration = this.tmiConfiguration(CLOCK);
    when(this.client.entityConfiguration(TMI)).thenReturn(this.tmiConfiguration);
  }

  @Test
  void fetch() throws Exception {
    final TrustMarkJwt trustMark = this.trustMark(TMI, LEAF, TYPE, this.tmiKeys, CLOCK);
    this.respond(trustMark);
    assertThat(this.fetcher.fetch(TMI, TYPE, LEAF)).isSameAs(trustMark);
  }

  @Test
  void delegationIsNotChecked() throws Exception {
    final ECKey ownerKey = TestJwts.key("owner-1");
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", "https://owner.example.com");
    claims.put("sub", TMI.getValue());
    claims.put("trust_mark_type", TYPE);
    claims.put("iat", NOW.minus(Duration.ofDays(1)).getEpochSecond());
    final TrustMarkDelegationJwt delegation =
        TrustMarkDelegationJwt.parse(TestJwts.sign("trust-mark-delegation+jwt", ownerKey, claims));
    final TrustMarkJwt trustMark = new FederationStatementSigner(this.tmiKeys).sign(new TrustMarkBuilder(TMI, LEAF, TYPE)
        .clockSettings(CLOCK).lifetime(Duration.ofDays(30)).delegation(delegation).build());
    this.respond(trustMark);
    assertThat(this.fetcher.fetch(TMI, TYPE, LEAF)).isSameAs(trustMark);
  }

  @Test
  void wrongContent() throws Exception {
    this.respond(this.trustMark(TMI, LEAF, "https://ta.example.com/tm/other", this.tmiKeys, CLOCK));
    assertThatThrownBy(() -> this.fetcher.fetch(TMI, TYPE, LEAF))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("trust_mark_type");

    this.respond(this.trustMark(TA, LEAF, TYPE, this.tmiKeys, CLOCK));
    assertThatThrownBy(() -> this.fetcher.fetch(TMI, TYPE, LEAF))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("iss");

    this.respond(this.trustMark(TMI, TA, TYPE, this.tmiKeys, CLOCK));
    assertThatThrownBy(() -> this.fetcher.fetch(TMI, TYPE, LEAF))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("sub");
  }

  @Test
  void invalidTrustMark() throws Exception {
    this.respond(this.trustMark(TMI, LEAF, TYPE, keys(NOW, ec("tmi-1")), CLOCK));
    assertThatThrownBy(() -> this.fetcher.fetch(TMI, TYPE, LEAF))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("signature");

    this.respond(this.trustMark(TMI, LEAF, TYPE, this.tmiKeys, clock(NOW.minus(Duration.ofDays(2)))));
    assertThatThrownBy(() -> this.fetcher.fetch(TMI, TYPE, LEAF))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("Expired");
  }

  @Test
  void invalidIssuerConfiguration() throws Exception {
    when(this.client.entityConfiguration(TMI))
        .thenReturn(this.tmiConfiguration(clock(NOW.minus(Duration.ofDays(8)))));
    assertThatThrownBy(() -> this.fetcher.fetch(TMI, TYPE, LEAF))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("Entity Configuration");
  }

  @Test
  void fetchError() throws Exception {
    final FederationFetchException error = new FederationFetchException(
        new FetchError(FetchError.Type.NO_ENDPOINT, null, null, "No endpoint"));
    when(this.client.trustMark(this.tmiConfiguration, TYPE, LEAF)).thenThrow(error);
    assertThatThrownBy(() -> this.fetcher.fetch(TMI, TYPE, LEAF)).isSameAs(error);
  }

  private void respond(final TrustMarkJwt trustMark) throws Exception {
    when(this.client.trustMark(this.tmiConfiguration, TYPE, LEAF)).thenReturn(trustMark);
  }

  private EntityConfigurationJwt tmiConfiguration(final ClockSettings clock) throws Exception {
    return new FederationStatementSigner(this.tmiKeys).sign(new EntityConfigurationBuilder(TMI)
        .jwks(this.tmiKeys.getJwkSet()).clockSettings(clock).authorityHints(List.of(TA)).build());
  }

  private TrustMarkJwt trustMark(final EntityID issuer, final EntityID subject, final String type,
      final CredentialFederationEntityKeys keys, final ClockSettings clock) throws Exception {
    return new FederationStatementSigner(keys).sign(
        new TrustMarkBuilder(issuer, subject, type).clockSettings(clock).lifetime(Duration.ofDays(1)).build());
  }

  private static ClockSettings clock(final Instant now) {
    return ClockSettings.defaults().withClock(Clock.fixed(now, ZoneOffset.UTC));
  }

}
