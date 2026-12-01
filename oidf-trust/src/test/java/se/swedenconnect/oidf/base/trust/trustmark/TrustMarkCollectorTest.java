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
package se.swedenconnect.oidf.base.trust.trustmark;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.TrustChainBuildOptions;
import se.swedenconnect.oidf.base.trust.TrustChainBuilder;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;

/**
 * Test cases for {@link TrustMarkCollector} and the trust mark policies.
 *
 * @author Martin Lindström
 */
class TrustMarkCollectorTest {

  private static final String TA = "https://ta.example.com";

  private static final String TA2 = "https://ta2.example.com";

  private static final String IM = "https://im.example.com";

  private static final String LEAF = "https://rp.example.com";

  private static final String TMI = "https://tmi.example.com";

  private static final String TMI2 = "https://tmi2.example.com";

  private static final String OWNER = "https://owner.example.com";

  private static final String TYPE = "https://ta.example.com/tm/certified";

  private static final String OTHER_TYPE = "https://ta.example.com/tm/other";

  private static final Duration MONTH = Duration.ofDays(30);

  /** A lifetime under the limit of the default status policy, so that the status is not checked. */
  private static final Duration SHORT = Duration.ofDays(1);

  private final TestFederation federation = new TestFederation();

  private final TrustChainValidator validator = new TrustChainValidator(CLOCK);

  private EntityTrust trust;

  @BeforeEach
  void setUp() {
    this.federation.subordinate(TA, IM).subordinate(IM, LEAF).subordinate(TA, TMI).subordinate(TA2, TMI2)
        .statusEndpoint(TMI).trustMarkIssuers(TA, TYPE, TMI, TMI2);
    this.trust = EntityTrust.of("test", this.federation.trusted(TA), this.federation.trusted(TA2));
  }

  @Test
  void validTrustMarks() throws Exception {
    final TrustMarkJwt fromTmi = this.federation.issueTrustMark(TMI, LEAF, TYPE, SHORT);
    final TrustMarkJwt fromTa = this.federation.issueTrustMark(TA, LEAF, OTHER_TYPE, SHORT);
    final TrustMarkJwt underOtherTrustAnchor = this.federation.issueTrustMark(TMI2, LEAF, TYPE, SHORT);

    assertThat(this.collect(this.collector())).extracting(TrustMarkJwt::serialize)
        .containsExactly(fromTmi.serialize(), fromTa.serialize(), underOtherTrustAnchor.serialize());
    assertThat(this.federation.calls()).noneMatch(c -> c.startsWith("status"));
  }

  @Test
  void issuerPolicy() throws Exception {
    this.federation.issueTrustMark(TMI, LEAF, OTHER_TYPE, MONTH);
    assertThat(this.collect(this.collector())).isEmpty();

    final TrustMarkCollector additional = new TrustMarkCollector(this.federation, this.validator,
        new FederationTrustMarkIssuerPolicy(Map.of(OTHER_TYPE, List.of(id(TMI)))),
        TrustMarkStatusPolicy.defaultPolicy(), null, CLOCK);
    assertThat(this.collect(additional)).hasSize(1);

    this.federation.trustMarkIssuers(TA, OTHER_TYPE);
    assertThat(this.collect(this.collector())).hasSize(1);
  }

  @Test
  void invalidTrustMarks() throws Exception {
    this.federation.issueExpiredTrustMark(TMI, LEAF, TYPE);
    this.federation.issueTrustMark("https://unknown.example.com", LEAF, TYPE, MONTH);
    this.federation.trustMarkOwner(TA, OTHER_TYPE, OWNER);
    this.federation.trustMarkIssuers(TA, OTHER_TYPE, TMI);
    this.federation.issueTrustMark(TMI, LEAF, OTHER_TYPE, MONTH);
    assertThat(this.collect(this.collector())).isEmpty();
  }

  @Test
  void delegatedTrustMark() throws Exception {
    this.federation.trustMarkOwner(TA, OTHER_TYPE, OWNER);
    this.federation.trustMarkIssuers(TA, OTHER_TYPE, TMI);
    final TrustMarkJwt delegated = this.federation.issueDelegatedTrustMark(OWNER, TMI, LEAF, OTHER_TYPE);
    assertThat(this.collect(this.collector())).extracting(TrustMarkJwt::serialize)
        .containsExactly(delegated.serialize());
  }

  @Test
  void statusOfTrustMarksWithoutExpiration() throws Exception {
    final TrustMarkJwt active = this.federation.issueTrustMark(TMI, LEAF, TYPE, null);
    final TrustMarkJwt revoked = this.federation.issueTrustMark(TMI, LEAF, TYPE, null);
    this.federation.status(revoked, "revoked");
    final TrustMarkJwt noStatusEndpoint = this.federation.issueTrustMark(TMI2, LEAF, TYPE, null);

    assertThat(this.collect(this.collector())).extracting(TrustMarkJwt::serialize)
        .containsExactly(active.serialize(), noStatusEndpoint.serialize());
    assertThat(this.federation.calls()).filteredOn(c -> c.startsWith("status")).hasSize(2);
  }

  @Test
  void statusPolicyPerType() throws Exception {
    final TrustMarkJwt revoked = this.federation.issueTrustMark(TMI, LEAF, TYPE, null);
    this.federation.status(revoked, "revoked");
    final TrustMarkCollector noCheck = new TrustMarkCollector(this.federation, this.validator,
        new FederationTrustMarkIssuerPolicy(), TypeTrustMarkStatusPolicy.builder().noCheck(TYPE).build(), null, CLOCK);
    assertThat(this.collect(noCheck)).hasSize(1);

    final TrustMarkJwt withExpiration = this.federation.issueTrustMark(TMI, LEAF, TYPE, MONTH);
    this.federation.status(withExpiration, "revoked");
    final TrustMarkCollector always = new TrustMarkCollector(this.federation, this.validator,
        new FederationTrustMarkIssuerPolicy(), TypeTrustMarkStatusPolicy.builder().check(TYPE, Duration.ZERO).build(),
        null, CLOCK);
    assertThat(this.collect(always)).isEmpty();
  }

  @Test
  void oldStatusIsFetchedAgain() throws Exception {
    this.federation.issueTrustMark(TMI, LEAF, TYPE, null);
    this.federation.statusIssuedAt(NOW.minus(Duration.ofDays(2)));
    assertThat(this.collect(this.collector())).hasSize(1);
    assertThat(this.federation.calls()).filteredOn(c -> c.startsWith("status")).hasSize(2);
  }

  @Test
  void statusEndpointDown() throws Exception {
    this.federation.issueTrustMark(TMI, LEAF, TYPE, null);
    this.federation.issueTrustMark(TMI, LEAF, TYPE, MONTH);
    final TrustMarkJwt shortLived = this.federation.issueTrustMark(TMI, LEAF, TYPE, SHORT);
    this.federation.statusUnavailable(TMI);
    assertThat(this.collect(this.collector())).extracting(TrustMarkJwt::serialize)
        .containsExactly(shortLived.serialize());
  }

  @Test
  void defaultStatusPolicy() {
    final TrustMarkJwt withoutExp = this.federation.issueTrustMark(TMI, LEAF, TYPE, null);
    final TrustMarkJwt longLived = this.federation.issueTrustMark(TMI, LEAF, TYPE, MONTH);
    final TrustMarkJwt atLimit = this.federation.issueTrustMark(TMI, LEAF, TYPE, Duration.ofDays(7));
    final TrustMarkJwt shortLived = this.federation.issueTrustMark(TMI, LEAF, TYPE, Duration.ofDays(7).minusSeconds(1));
    final TrustMarkStatusPolicy policy = TrustMarkStatusPolicy.defaultPolicy();
    assertThat(policy.getMaxStatusAge(withoutExp)).isEqualTo(Duration.ofDays(1));
    assertThat(policy.getMaxStatusAge(longLived)).isEqualTo(Duration.ofDays(1));
    assertThat(policy.getMaxStatusAge(atLimit)).isEqualTo(Duration.ofDays(1));
    assertThat(policy.getMaxStatusAge(shortLived)).isNull();

    final LifetimeTrustMarkStatusPolicy configured =
        new LifetimeTrustMarkStatusPolicy(Duration.ofDays(60), Duration.ofHours(2));
    assertThat(configured.getMaxStatusAge(longLived)).isNull();
    assertThat(configured.getMaxStatusAge(withoutExp)).isEqualTo(Duration.ofHours(2));
    assertThatThrownBy(() -> new LifetimeTrustMarkStatusPolicy(Duration.ofDays(-1), null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new LifetimeTrustMarkStatusPolicy(null, Duration.ofDays(-1)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void fetchedWhenNotPresented() throws Exception {
    this.federation.trustMarkEndpoint(TMI).trustMarkEndpoint(TMI2);
    final TrustMarkJwt fetched = this.federation.issueTrustMarkAtIssuer(TMI, LEAF, TYPE, null);
    this.federation.status(fetched, "revoked");

    assertThat(this.collect(this.fetching(TrustMarkFetchPolicy.WhenPresented.KEEP)))
        .extracting(TrustMarkJwt::serialize).containsExactly(fetched.serialize());
    assertThat(this.federation.calls())
        .contains("trust-mark " + TMI + " " + TYPE, "trust-mark " + TMI2 + " " + TYPE)
        .noneMatch(c -> c.startsWith("status"));
  }

  @Test
  void presentedTrustMarkIsKept() throws Exception {
    this.federation.trustMarkEndpoint(TMI);
    this.federation.issueTrustMarkAtIssuer(TMI, LEAF, TYPE, MONTH);
    final TrustMarkJwt presented = this.federation.issueTrustMark(TMI2, LEAF, TYPE, MONTH);

    assertThat(this.collect(this.fetching(TrustMarkFetchPolicy.WhenPresented.KEEP)))
        .extracting(TrustMarkJwt::serialize).containsExactly(presented.serialize());
    assertThat(this.federation.calls()).noneMatch(c -> c.startsWith("trust-mark"));
  }

  @Test
  void presentedTrustMarkIsRenewed() throws Exception {
    this.federation.trustMarkEndpoint(TMI);
    this.federation.issueTrustMark(TMI, LEAF, TYPE, MONTH);
    final TrustMarkJwt newer = this.federation.issueTrustMarkAtIssuer(TMI, LEAF, TYPE, MONTH);

    assertThat(this.collect(this.fetching(TrustMarkFetchPolicy.WhenPresented.RENEW)))
        .extracting(TrustMarkJwt::serialize).containsExactly(newer.serialize());
  }

  @Test
  void failedRenewalKeepsPresentedTrustMark() throws Exception {
    this.federation.trustMarkEndpoint(TMI);
    final TrustMarkJwt presented = this.federation.issueTrustMark(TMI, LEAF, TYPE, MONTH);
    assertThat(this.collect(this.fetching(TrustMarkFetchPolicy.WhenPresented.RENEW)))
        .extracting(TrustMarkJwt::serialize).containsExactly(presented.serialize());
    assertThat(this.federation.calls()).contains("trust-mark " + TMI + " " + TYPE);
  }

  @Test
  void failedRenewalChecksStatusOfPresentedTrustMark() throws Exception {
    this.federation.trustMarkEndpoint(TMI);
    this.federation.status(this.federation.issueTrustMark(TMI, LEAF, TYPE, null), "revoked");
    assertThat(this.collect(this.fetching(TrustMarkFetchPolicy.WhenPresented.RENEW))).isEmpty();
    assertThat(this.federation.calls()).contains("status " + TMI + " " + TYPE);
  }

  @Test
  void fetchFailuresAreLoggedOnly() throws Exception {
    this.federation.trustMarkEndpoint(TMI).trustMarkEndpoint(TMI2);
    this.federation.issueTrustMarkAtIssuer(TMI2, LEAF, TYPE, MONTH);
    this.federation.unavailable(TMI2);
    assertThat(this.collect(this.fetching(TrustMarkFetchPolicy.WhenPresented.KEEP))).isEmpty();
    assertThat(this.federation.calls()).contains("trust-mark " + TMI + " " + TYPE);
  }

  @Test
  void configuredIssuersAreAsked() throws Exception {
    this.federation.trustMarkIssuers(TA, OTHER_TYPE).trustMarkEndpoint(TMI);
    final TrustMarkJwt fetched = this.federation.issueTrustMarkAtIssuer(TMI, LEAF, OTHER_TYPE, MONTH);
    assertThat(this.collect(this.fetching(new TrustMarkFetchPolicy.Entry(OTHER_TYPE, id(TMI), null))))
        .extracting(TrustMarkJwt::serialize).containsExactly(fetched.serialize());
    assertThat(this.collect(this.fetching(new TrustMarkFetchPolicy.Entry(OTHER_TYPE, null, null)))).isEmpty();
  }

  @Test
  void namedIssuerIsAcceptedWithoutIssuerPolicy() throws Exception {
    final String unlisted = "https://ta.example.com/tm/unlisted";
    this.federation.trustMarkEndpoint(TMI);
    final TrustMarkJwt fetched = this.federation.issueTrustMarkAtIssuer(TMI, LEAF, unlisted, MONTH);
    assertThat(this.collect(this.fetching(new TrustMarkFetchPolicy.Entry(unlisted, id(TMI), null))))
        .extracting(TrustMarkJwt::serialize).containsExactly(fetched.serialize());

    final int calls = this.federation.calls().size();
    assertThat(this.collect(this.fetching(new TrustMarkFetchPolicy.Entry(unlisted, null, null)))).isEmpty();
    assertThat(this.federation.calls().subList(calls, this.federation.calls().size()))
        .noneMatch(c -> c.startsWith("trust-mark"));
  }

  @Test
  void namedIssuersReplaceTheTrustAnchorList() throws Exception {
    this.federation.trustMarkEndpoint(TMI).trustMarkEndpoint(TMI2);
    this.federation.issueTrustMarkAtIssuer(TMI2, LEAF, TYPE, MONTH);
    assertThat(this.collect(this.fetching(new TrustMarkFetchPolicy.Entry(TYPE, id(TMI), null)))).isEmpty();
    assertThat(this.federation.calls()).contains("trust-mark " + TMI + " " + TYPE)
        .doesNotContain("trust-mark " + TMI2 + " " + TYPE);
  }

  @Test
  void duplicateTypesAreRejected() {
    assertThatThrownBy(() -> new TrustMarkFetchPolicy(List.of(new TrustMarkFetchPolicy.Entry(TYPE, null, null),
        new TrustMarkFetchPolicy.Entry(TYPE, null, TrustMarkFetchPolicy.WhenPresented.RENEW))))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(new TrustMarkFetchPolicy.Entry(TYPE, null, null).getWhenPresented())
        .isEqualTo(TrustMarkFetchPolicy.WhenPresented.KEEP);
  }

  @Test
  void fetchOne() throws Exception {
    final TrustChain chain = this.chain();
    final TrustMarkCollector collector = this.collector();
    this.federation.trustMarkEndpoint(TMI).trustMarkEndpoint(TMI2);

    assertThat(collector.fetch(chain, this.trust, TYPE, null)).isEmpty();
    assertThat(this.federation.calls()).contains("trust-mark " + TMI + " " + TYPE, "trust-mark " + TMI2 + " " + TYPE);

    final TrustMarkJwt issued = this.federation.issueTrustMarkAtIssuer(TMI2, LEAF, TYPE, SHORT);
    assertThat(collector.fetch(chain, this.trust, TYPE, null)).map(TrustMarkJwt::serialize)
        .contains(issued.serialize());

    this.federation.issueTrustMarkAtIssuer(TMI, LEAF, OTHER_TYPE, SHORT);
    assertThat(collector.fetch(chain, this.trust, OTHER_TYPE, null)).isEmpty();
    assertThat(collector.fetch(chain, this.trust, OTHER_TYPE, id(TMI))).isPresent();
  }

  @Test
  void fetchOneFails() throws Exception {
    final TrustChain chain = this.chain();
    final TrustMarkCollector collector = this.collector();
    this.federation.trustMarkEndpoint(TMI).trustMarkEndpoint(TMI2);
    this.federation.issueTrustMarkAtIssuer(TMI2, LEAF, TYPE, SHORT);
    this.federation.unavailable(TMI);

    assertThat(collector.fetch(chain, this.trust, TYPE, null)).isPresent();
    this.federation.unavailable(TMI2);
    assertThatThrownBy(() -> collector.fetch(chain, this.trust, TYPE, null))
        .isInstanceOf(FederationException.class);
  }

  private TrustChain chain() throws Exception {
    return new TrustChainBuilder(this.federation).build(new EntityID(LEAF),
        TrustChainBuildOptions.of(this.trust).withValidation(this.validator, this.trust)).getChains().getFirst();
  }

  private TrustMarkCollector fetching(final TrustMarkFetchPolicy.WhenPresented whenPresented) {
    return this.fetching(new TrustMarkFetchPolicy.Entry(TYPE, null, whenPresented));
  }

  private TrustMarkCollector fetching(final TrustMarkFetchPolicy.Entry entry) {
    return new TrustMarkCollector(this.federation, this.validator, null, null,
        new TrustMarkFetchPolicy(List.of(entry)), CLOCK);
  }

  private List<TrustMarkJwt> collect(final TrustMarkCollector collector) throws Exception {
    return collector.collect(this.chain(), this.trust);
  }

  private TrustMarkCollector collector() {
    return new TrustMarkCollector(this.federation, this.validator, new FederationTrustMarkIssuerPolicy(),
        TrustMarkStatusPolicy.defaultPolicy(), null, CLOCK);
  }

}
