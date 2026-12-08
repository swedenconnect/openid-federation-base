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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.trust.CachingTestClient;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.PathFailure;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.TrustChainBuildOptions;
import se.swedenconnect.oidf.base.trust.trustmark.FederationTrustMarkIssuerPolicy;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkFetchPolicy;
import se.swedenconnect.oidf.base.trust.trustmark.TypeTrustMarkStatusPolicy;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.TestFederation.ids;

/**
 * Test cases for {@link EntityResolver}.
 *
 * @author Martin Lindström
 */
class EntityResolverTest {

  private static final String TA = "https://ta.example.com";

  private static final String IM = "https://im.example.com";

  private static final String LEAF = "https://rp.example.com";

  private static final String TMI = "https://tmi.example.com";

  private static final String TYPE = "https://ta.example.com/tm/certified";

  private static final Duration MONTH = Duration.ofDays(30);

  private final TestFederation federation = new TestFederation();

  @Test
  void resolve() throws Exception {
    this.federation.subordinate(TA, IM).subordinate(IM, LEAF).subordinate(TA, TMI).statusEndpoint(TMI)
        .trustMarkIssuers(TA, TYPE, TMI);
    final TrustMarkJwt valid = this.federation.issueTrustMark(TMI, LEAF, TYPE, null);
    this.federation.status(this.federation.issueTrustMark(TMI, LEAF, TYPE, null), "revoked");
    this.federation.issueExpiredTrustMark(TMI, LEAF, TYPE);

    final ResolvedEntity entity = this.resolver(this.federation).resolve(id(LEAF), this.trust());
    assertThat(entity.getSubject()).isEqualTo(id(LEAF));
    assertThat(entity.getTrustChain().getIntermediates()).containsExactly(id(IM));
    assertThat(entity.getMetadata().getMetadata(EntityType.FEDERATION_ENTITY))
        .containsEntry("organization_name", "Leaf");
    assertThat(entity.getTrustMarks()).extracting(TrustMarkJwt::serialize).containsExactly(valid.serialize());
    assertThat(entity.getExpirationTime()).isEqualTo(TestFederation.NOW.plus(Duration.ofDays(7)));
    assertThat(entity.toString()).contains(LEAF);
  }

  @Test
  void expirationTimeIncludesTrustMarks() throws Exception {
    this.federation.subordinate(TA, LEAF).subordinate(TA, TMI).trustMarkIssuers(TA, TYPE, TMI);
    final TrustMarkJwt trustMark = this.federation.issueTrustMark(TMI, LEAF, TYPE, Duration.ofDays(1));

    final ResolvedEntity entity = this.resolver(this.federation).resolve(id(LEAF), this.trust());
    assertThat(entity.getTrustMarks()).extracting(TrustMarkJwt::serialize).containsExactly(trustMark.serialize());
    assertThat(entity.getExpirationTime()).isEqualTo(TestFederation.NOW.plus(Duration.ofDays(1)));
    assertThat(entity.getResolveResponse()).isNull();
  }

  @Test
  void trustMarkPolicies() throws Exception {
    final String otherType = "https://ta.example.com/tm/other";
    this.federation.subordinate(TA, LEAF).subordinate(TA, TMI).statusEndpoint(TMI);
    this.federation.status(this.federation.issueTrustMark(TMI, LEAF, otherType, null), "revoked");

    assertThat(this.resolver(this.federation).resolve(id(LEAF), this.trust()).getTrustMarks()).isEmpty();
    final EntityResolver resolver = EntityResolver.builder(this.federation)
        .clockSettings(CLOCK)
        .validator(new TrustChainValidator(CLOCK))
        .trustMarkIssuerPolicy(new FederationTrustMarkIssuerPolicy(Map.of(otherType, List.of(id(TMI)))))
        .trustMarkStatusPolicy(TypeTrustMarkStatusPolicy.builder().noCheck(otherType).build())
        .build();
    assertThat(resolver.resolve(id(LEAF), this.trust()).getTrustMarks()).hasSize(1);

    final EntityResolver constructed = new EntityResolver(this.federation, null,
        new FederationTrustMarkIssuerPolicy(Map.of(otherType, List.of(id(TMI)))),
        TypeTrustMarkStatusPolicy.builder().noCheck(otherType).build(), null, null, null, null, CLOCK);
    assertThat(constructed.resolve(id(LEAF), this.trust()).getTrustMarks()).hasSize(1);
  }

  @Test
  void trustMarksFromIssuers() throws Exception {
    this.federation.subordinate(TA, LEAF).subordinate(TA, TMI).trustMarkEndpoint(TMI).trustMarkIssuers(TA, TYPE, TMI);
    final TrustMarkJwt fetched = this.federation.issueTrustMarkAtIssuer(TMI, LEAF, TYPE, MONTH);
    final EntityResolver resolver = EntityResolver.builder(this.federation)
        .clockSettings(CLOCK)
        .trustMarkFetchPolicy(new TrustMarkFetchPolicy(List.of(new TrustMarkFetchPolicy.Entry(TYPE, null, null))))
        .build();
    assertThat(resolver.resolve(id(LEAF), this.trust()).getTrustMarks()).extracting(TrustMarkJwt::serialize)
        .containsExactly(fetched.serialize());
  }

  @Test
  void defaultConstructor() {
    this.federation.subordinate(IM, LEAF);
    final EntityResolutionException e = catchThrowableOfType(EntityResolutionException.class,
        () -> new EntityResolver(this.federation).resolve(id(LEAF), this.trust()));
    assertThat(e.getPathFailures()).extracting(PathFailure::getReason)
        .containsExactly(PathFailure.Reason.NO_TRUST_ANCHOR);
  }

  @Test
  void noValidChain() {
    this.federation.subordinate(IM, LEAF);
    final EntityResolutionException e = catchThrowableOfType(EntityResolutionException.class,
        () -> this.resolver(this.federation).resolve(id(LEAF), this.trust()));
    assertThat(e.getMessage()).contains("'test'");
    assertThat(e.getPathFailures()).extracting(PathFailure::getReason)
        .containsExactly(PathFailure.Reason.NO_TRUST_ANCHOR);
    assertThat(e.getMetadataFailures()).isEmpty();
  }

  @Test
  void nextChainIsTriedWhenMetadataCannotBeResolved() throws Exception {
    this.federation.subordinate(TA, LEAF).subordinate(TA, IM).subordinate(IM, LEAF);
    this.federation.policy(TA, LEAF, EntityType.FEDERATION_ENTITY.getValue(),
        Map.of("organization_name", Map.of("one_of", List.of("Other"))));

    final ResolvedEntity entity = this.resolver(this.federation).resolve(id(LEAF), this.trust());
    assertThat(entity.getTrustChain().getIntermediates()).containsExactly(id(IM));

    this.federation.policy(IM, LEAF, EntityType.FEDERATION_ENTITY.getValue(),
        Map.of("organization_name", Map.of("one_of", List.of("Other"))));
    final EntityResolutionException e = catchThrowableOfType(EntityResolutionException.class,
        () -> this.resolver(this.federation).resolve(id(LEAF), this.trust()));
    assertThat(e.getMetadataFailures()).hasSize(2);
  }

  @Test
  void buildOptionsAreUsed() throws Exception {
    this.federation.subordinate(TA, IM).hosted(IM, LEAF, false);
    final EntityResolver resolver = this.resolver(this.federation);
    assertThat(catchThrowableOfType(EntityResolutionException.class,
        () -> resolver.resolve(id(LEAF), this.trust()))).isNotNull();
    assertThat(resolver.resolve(id(LEAF), this.trust(),
        TrustChainBuildOptions.of(this.trust()).withHostingEntities(ids(IM))).getSubject()).isEqualTo(id(LEAF));
  }

  @Test
  void buildLimits() throws Exception {
    this.federation.subordinate(TA, IM).subordinate(IM, LEAF);
    final EntityResolver defaults = this.resolver(this.federation);
    assertThat(defaults.buildOptions(this.trust()).getMaxPathLength())
        .isEqualTo(TrustChainBuildOptions.DEFAULT_MAX_PATH_LENGTH);
    assertThat(defaults.buildOptions(this.trust()).getMaxRequests())
        .isEqualTo(TrustChainBuildOptions.DEFAULT_MAX_REQUESTS);
    assertThat(defaults.resolve(id(LEAF), this.trust()).getSubject()).isEqualTo(id(LEAF));

    final EntityResolver shortPaths = EntityResolver.builder(this.federation).clockSettings(CLOCK)
        .maxPathLength(0).build();
    assertThat(shortPaths.buildOptions(this.trust()).getMaxPathLength()).isZero();
    assertThat(catchThrowableOfType(EntityResolutionException.class,
        () -> shortPaths.resolve(id(LEAF), this.trust()))).isNotNull();

    final EntityResolver fewRequests = EntityResolver.builder(this.federation).clockSettings(CLOCK)
        .maxRequests(1).build();
    final EntityResolutionException e = catchThrowableOfType(EntityResolutionException.class,
        () -> fewRequests.resolve(id(LEAF), this.trust()));
    assertThat(e.isRequestLimitReached()).isTrue();

    assertThatThrownBy(() -> EntityResolver.builder(this.federation).maxPathLength(-1).build())
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> EntityResolver.builder(this.federation).maxRequests(0).build())
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void secondResolutionMakesNoRequests() throws Exception {
    this.federation.subordinate(TA, IM).subordinate(IM, LEAF).subordinate(TA, TMI).statusEndpoint(TMI)
        .trustMarkIssuers(TA, TYPE, TMI);
    this.federation.issueTrustMark(TMI, LEAF, TYPE, null);
    this.federation.issueTrustMark(TMI, LEAF, TYPE, Duration.ofDays(1));
    final CachingTestClient client = new CachingTestClient(this.federation);
    final EntityResolver resolver = this.resolver(client);

    final ResolvedEntity first = resolver.resolve(id(LEAF), this.trust());
    assertThat(first.getTrustMarks()).hasSize(2);
    final int requests = client.requests().size();
    assertThat(client.requests()).anyMatch(uri -> uri.getPath().equals("/status"));

    final ResolvedEntity second = resolver.resolve(id(LEAF), this.trust());
    assertThat(client.requests()).hasSize(requests);
    assertThat(second.getTrustMarks()).extracting(TrustMarkJwt::serialize)
        .containsExactlyElementsOf(first.getTrustMarks().stream().map(TrustMarkJwt::serialize).toList());
  }

  private EntityResolver resolver(final FederationClient client) {
    return EntityResolver.builder(client).clockSettings(CLOCK).build();
  }

  private EntityTrust trust() {
    return EntityTrust.of("test", this.federation.trusted(TA));
  }

}
