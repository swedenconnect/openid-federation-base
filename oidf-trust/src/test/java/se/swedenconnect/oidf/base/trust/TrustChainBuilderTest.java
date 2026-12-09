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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.nimbus.federation.RegistrationPolicyRule;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.trust.TrustChainBuildOptions.Direction;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.net.URI;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.TestFederation.ids;

/**
 * Test cases for {@link TrustChainBuilder}.
 *
 * @author Martin Lindström
 */
class TrustChainBuilderTest {

  private static final String TA = "https://ta.example.com";

  private static final String TA2 = "https://ta2.example.com";

  private static final String IM1 = "https://im1.example.com";

  private static final String IM2 = "https://im2.example.com";

  private static final String LEAF = "https://rp.example.com";

  private static final String OTHER = "https://other.example.com";

  private static final String POLICY = "https://example.com/policy/default";

  private static final TrustChainBuildOptions OPTIONS = TrustChainBuildOptions.of(id(TA));

  private static final TrustChainBuildOptions TOP_DOWN = OPTIONS.withDirection(Direction.TOP_DOWN);

  private final TestFederation federation = new TestFederation();

  private final TrustChainBuilder builder = new TrustChainBuilder(this.federation);

  @Test
  void bottomUp() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS);
    assertThat(result.getChains()).hasSize(1);
    assertThat(result.getFailures()).isEmpty();
    assertThat(result.isFromHints()).isFalse();
    assertThat(result.isRequestLimitReached()).isFalse();

    final TrustChain chain = result.getChains().getFirst();
    assertThat(chain.getSubject()).isEqualTo(id(LEAF));
    assertThat(chain.getTrustAnchor()).isEqualTo(id(TA));
    assertThat(chain.getIntermediates()).containsExactly(id(IM1));
    assertThat(chain.getLength()).isEqualTo(4);
    assertThat(chain.getSubordinateStatements()).extracting(s -> s.getIssuer().getValue()).containsExactly(IM1, TA);
    assertThat(this.federation.calls()).containsExactly("ec " + LEAF, "ec " + IM1, "fetch " + IM1 + " " + LEAF,
        "ec " + TA, "fetch " + TA + " " + IM1);
  }

  @Test
  void severalPathsShortestFirst() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, LEAF);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS);
    assertThat(result.getChains()).extracting(TrustChain::getLength).containsExactly(3, 4);
  }

  @Test
  void subjectIsTrustAnchor() throws Exception {
    this.federation.subordinate(TA, IM1);
    for (final TrustChainBuildOptions options : List.of(OPTIONS, TOP_DOWN)) {
      final TrustChain chain = this.builder.build(id(TA), options).getChains().getFirst();
      assertThat(chain.getLength()).isEqualTo(1);
      assertThat(chain.getStatements()).containsExactly(chain.getTrustAnchorConfiguration());
      assertThat(chain.getIntermediates()).isEmpty();
    }
  }

  @Test
  void severalTrustAnchors() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA2, LEAF);

    assertThat(this.builder.build(id(LEAF), TrustChainBuildOptions.of(id(TA), id(TA2))).getChains())
        .extracting(c -> c.getTrustAnchor().getValue()).containsExactly(TA2, TA);
    assertThat(this.builder.build(id(LEAF), TrustChainBuildOptions.of(id(TA), id(TA2))
        .withDirection(Direction.TOP_DOWN)).getChains())
        .extracting(c -> c.getTrustAnchor().getValue()).containsExactly(TA2, TA);

    final TrustChainBuildResult onlyTa = this.builder.build(id(LEAF), OPTIONS);
    assertThat(onlyTa.getChains()).extracting(c -> c.getTrustAnchor().getValue()).containsExactly(TA);
    assertThat(onlyTa.getFailures()).extracting(PathFailure::getReason)
        .containsExactly(PathFailure.Reason.NO_TRUST_ANCHOR);
  }

  @Test
  void pathStopsAtTrustAnchor() throws Exception {
    this.federation.subordinate(TA2, TA).subordinate(TA, LEAF);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS);
    assertThat(result.getChains()).extracting(TrustChain::getLength).containsExactly(3);
    assertThat(this.federation.calls()).noneMatch(c -> c.contains(TA2));
  }

  @Test
  void loop() {
    this.federation.subordinate(IM1, LEAF).subordinate(IM2, IM1).subordinate(IM1, IM2);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS));
    assertThat(e.getFailures()).extracting(PathFailure::getReason).containsExactly(PathFailure.Reason.LOOP);
    assertThat(e.getFailures().getFirst().getPath()).isEqualTo(ids(LEAF, IM1, IM2, IM1));
    assertThat(e.isRequestLimitReached()).isFalse();
    assertThat(e.getErrorCode()).isEqualTo(TrustErrorCodes.NO_TRUST_CHAIN);
  }

  @Test
  void maxPathLength() throws Exception {
    this.federation.subordinate(TA, IM2).subordinate(IM2, IM1).subordinate(IM1, LEAF);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS.withMaxPathLength(1)));
    assertThat(e.getFailures()).extracting(PathFailure::getReason).containsExactly(PathFailure.Reason.MAX_PATH_LENGTH);
    assertThat(e.getFailures().getFirst().getEntity()).isEqualTo(id(IM2));

    assertThat(this.builder.build(id(LEAF), OPTIONS.withMaxPathLength(2)).getChains()).hasSize(1);
    assertThat(this.builder.build(id(LEAF), TOP_DOWN.withMaxPathLength(2)).getChains()).hasSize(1);
    assertThatThrownBy(() -> this.builder.build(id(LEAF), TOP_DOWN.withMaxPathLength(1)))
        .isInstanceOf(TrustChainException.class);
  }

  @Test
  void brokenPathIsSkipped() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, LEAF)
        .unavailable(IM1);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS);
    assertThat(result.getChains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM2));
    assertThat(result.getFailures()).hasSize(1);
    final PathFailure failure = result.getFailures().getFirst();
    assertThat(failure.getReason()).isEqualTo(PathFailure.Reason.FETCH_FAILED);
    assertThat(failure.getEntity()).isEqualTo(id(IM1));
    assertThat(failure.getPath()).isEqualTo(ids(LEAF, IM1));
    assertThat(failure.getFetchError()).isNotNull();
    assertThat(failure.getFetchError().type()).isEqualTo(FetchError.Type.CONNECTION_ERROR);
  }

  @Test
  void superiorThatDoesNotKnowTheSubject() {
    this.federation.subordinate(TA, IM1).subordinate(IM1, OTHER).authorityHint(LEAF, IM1).authorityHint(LEAF, TA)
        .wrongStatementSubject(TA, LEAF, IM2);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS));
    assertThat(e.getFailures()).extracting(PathFailure::getReason)
        .containsExactly(PathFailure.Reason.FETCH_FAILED, PathFailure.Reason.INVALID_STATEMENT);
    final FetchError fetchError = e.getFailures().getFirst().getFetchError();
    assertThat(fetchError).isNotNull();
    assertThat(fetchError.errorCode()).isEqualTo("not_found");
  }

  @Test
  void constraints() {
    this.federation.subordinate(TA, IM1, new TrustChainConstraints(0, null, null, null)).subordinate(IM1, LEAF);
    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS));
    assertThat(e.getFailures()).extracting(PathFailure::getReason).containsExactly(PathFailure.Reason.CONSTRAINTS);
    assertThat(e.getFailures().getFirst().getMessage()).contains("max_path_length");
  }

  @Test
  void namingConstraints() throws Exception {
    this.federation.subordinate(TA, IM1, new TrustChainConstraints(null, List.of(".example.com"), null, null))
        .subordinate(IM1, LEAF)
        .subordinate(TA, IM2, new TrustChainConstraints(null, null, List.of("rp.example.com"), null))
        .subordinate(IM2, LEAF);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS);
    assertThat(result.getChains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM1));
    assertThat(result.getFailures()).extracting(PathFailure::getReason).containsExactly(PathFailure.Reason.CONSTRAINTS);
    assertThat(result.getFailures().getFirst().getMessage()).contains("excluded");
  }

  @Test
  void excludedEntities() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, LEAF);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS.withExcludedEntities(ids(IM1)));
    assertThat(result.getChains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM2));
    assertThat(result.getFailures()).extracting(PathFailure::getReason).containsExactly(PathFailure.Reason.EXCLUDED);
    assertThat(this.federation.calls()).noneMatch(c -> c.contains(IM1));

    assertThat(this.builder.build(id(LEAF), TOP_DOWN.withExcludedEntities(ids(IM1))).getChains())
        .extracting(TrustChain::getIntermediates).containsExactly(ids(IM2));

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS.withExcludedEntities(ids(LEAF))));
    assertThat(e.getFailures()).extracting(PathFailure::getReason).containsExactly(PathFailure.Reason.EXCLUDED);
  }

  @Test
  void hostedSubjectIsNotFoundBottomUp() {
    this.federation.subordinate(TA, IM1).hosted(IM1, LEAF, false);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS));
    assertThat(e.getFailures()).extracting(PathFailure::getReason).containsExactly(PathFailure.Reason.FETCH_FAILED);
    assertThat(e.getMessage()).contains(LEAF);
  }

  @ParameterizedTest
  @ValueSource(booleans = { false, true })
  void topDownWithEcLocation(final boolean dataUrl) throws Exception {
    this.federation.subordinate(TA, IM1).hosted(IM1, LEAF, dataUrl).subordinate(TA, IM2).subordinate(IM2, OTHER);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), TOP_DOWN);
    final TrustChain chain = result.getChains().getFirst();
    assertThat(result.getChains()).hasSize(1);
    assertThat(chain.getIntermediates()).containsExactly(id(IM1));
    assertThat(chain.getSubjectConfiguration().getSubject()).isEqualTo(id(LEAF));
    assertThat(result.getFailures()).isEmpty();
    assertThat(this.federation.calls()).contains("list " + IM2).anyMatch(c -> c.startsWith("ec " + LEAF + " "));
  }

  @Test
  void topDownSearchesTheWholeTree() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, LEAF)
        .subordinate(IM2, IM1);

    assertThat(this.builder.build(id(LEAF), TOP_DOWN).getChains()).extracting(TrustChain::getIntermediates)
        .containsExactly(ids(IM1), ids(IM2), ids(IM1, IM2));
  }

  @Test
  void topDownWithoutIntermediateFilter() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, OTHER)
        .noIntermediateFilter(TA);

    assertThat(this.builder.build(id(LEAF), TOP_DOWN).getChains()).hasSize(1);
    assertThat(this.federation.calls()).contains("list-intermediates " + TA, "ec " + OTHER)
        .doesNotContain("list " + OTHER);
  }

  @Test
  void topDownNotFound() {
    this.federation.subordinate(TA, IM1).subordinate(TA2, IM2);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), TrustChainBuildOptions.of(id(TA), id(TA2))
            .withDirection(Direction.TOP_DOWN)));
    assertThat(e.getFailures()).extracting(PathFailure::getReason)
        .containsExactly(PathFailure.Reason.NOT_FOUND, PathFailure.Reason.NOT_FOUND);
    assertThat(e.getFailures()).extracting(PathFailure::getEntity).containsExactly(id(TA), id(TA2));
  }

  @Test
  void topDownPrunesOnConstraints() {
    this.federation.subordinate(TA, IM1, new TrustChainConstraints(null, List.of(".example.org"), null, null))
        .subordinate(IM1, LEAF);

    assertThatThrownBy(() -> this.builder.build(id(LEAF), TOP_DOWN)).isInstanceOf(TrustChainException.class);
    assertThat(this.federation.calls()).doesNotContain("list " + IM1);
  }

  @Test
  void registrationPolicyBottomUp() throws Exception {
    this.federation.subordinate(TA, IM1, registrationPolicy(null)).subordinate(IM1, LEAF)
        .registrationPolicy(TA, IM1, POLICY);
    final TrustChainException e =
        catchThrowableOfType(TrustChainException.class, () -> this.builder.build(id(LEAF), OPTIONS));
    assertThat(e.getFailures()).extracting(PathFailure::getReason).containsExactly(PathFailure.Reason.CONSTRAINTS);
    assertThat(e.getFailures().getFirst().getMessage()).contains("about " + LEAF);

    this.federation.registrationPolicy(IM1, LEAF, POLICY);
    assertThat(this.builder.build(id(LEAF), OPTIONS).getChains()).hasSize(1);
  }

  @Test
  void registrationPolicyForTheSubjectsEntityTypes() throws Exception {
    this.federation.subordinate(TA, IM1, registrationPolicy(List.of("openid_relying_party")))
        .subordinate(IM1, LEAF).entityType(LEAF, "openid_relying_party");
    assertThatThrownBy(() -> this.builder.build(id(LEAF), OPTIONS)).isInstanceOf(TrustChainException.class);
    assertThatThrownBy(() -> this.builder.build(id(LEAF), TOP_DOWN)).isInstanceOf(TrustChainException.class);

    this.federation.registrationPolicy(IM1, LEAF, POLICY);
    assertThat(this.builder.build(id(LEAF), OPTIONS).getChains()).hasSize(1);
    assertThat(this.builder.build(id(LEAF), TOP_DOWN).getChains()).hasSize(1);
    assertThat(this.builder.build(id(IM1), OPTIONS).getChains()).hasSize(1);
  }

  @Test
  void topDownPrunesOnRegistrationPolicyOfIntermediates() {
    this.federation.subordinate(TA, IM1, registrationPolicy(List.of("federation_entity")))
        .subordinate(IM1, LEAF).entityType(LEAF, "openid_relying_party");

    assertThatThrownBy(() -> this.builder.build(id(LEAF), TOP_DOWN)).isInstanceOf(TrustChainException.class);
    assertThat(this.federation.calls()).doesNotContain("list " + IM1);
  }

  @Test
  void registrationPolicyOfHostedSubject() throws Exception {
    this.federation.subordinate(TA, IM1, registrationPolicy(List.of("openid_relying_party")))
        .hosted(IM1, LEAF, false).entityType(LEAF, "openid_relying_party").subordinate(TA, IM2)
        .subordinate(IM2, OTHER);
    final TrustChainBuildOptions hint = OPTIONS.withHostingEntities(ids(IM1));
    final TrustChainException e =
        catchThrowableOfType(TrustChainException.class, () -> this.builder.build(id(LEAF), hint));
    assertThat(e.getFailures()).extracting(PathFailure::getReason).contains(PathFailure.Reason.CONSTRAINTS);

    this.federation.registrationPolicy(IM1, LEAF, POLICY);
    assertThat(this.builder.build(id(LEAF), hint).getChains()).hasSize(1);
    assertThat(this.builder.build(id(LEAF), TOP_DOWN).getChains()).hasSize(1);
  }

  @Test
  void topDownBrokenBranch() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, OTHER)
        .unavailable(IM2);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), TOP_DOWN);
    assertThat(result.getChains()).hasSize(1);
    assertThat(result.getFailures()).extracting(PathFailure::getEntity).containsExactly(id(IM2));
    assertThat(result.getFailures().getFirst().getPath()).isEqualTo(ids(TA, IM2));
  }

  @Test
  void hostingEntityHint() throws Exception {
    this.federation.subordinate(TA, IM1).hosted(IM1, LEAF, false).subordinate(TA, IM2);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS.withHostingEntities(ids(IM1)));
    assertThat(result.isFromHints()).isTrue();
    assertThat(result.getChains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM1));
    assertThat(this.federation.calls()).noneMatch(c -> c.startsWith("list"));

    final TrustChainBuildResult direct = this.builder.build(id(IM1), OPTIONS.withHostingEntities(ids(TA)));
    assertThat(direct.getChains()).extracting(TrustChain::getLength).containsExactly(3);
  }

  @Test
  void knownPathHint() throws Exception {
    this.federation.subordinate(TA, IM2).subordinate(IM2, IM1).subordinate(IM1, LEAF).subordinate(TA, LEAF);

    final TrustChainBuildResult result =
        this.builder.build(id(LEAF), OPTIONS.withKnownPaths(List.of(ids(TA, IM2, IM1))));
    assertThat(result.isFromHints()).isTrue();
    assertThat(result.getChains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM1, IM2));
  }

  @Test
  void brokenHintFallsBack() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2);

    final TrustChainBuildResult result =
        this.builder.build(id(LEAF), OPTIONS.withKnownPaths(List.of(ids(TA, IM2))));
    assertThat(result.isFromHints()).isFalse();
    assertThat(result.getChains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM1));
    assertThat(result.getFailures()).extracting(PathFailure::getPath).containsExactly(ids(TA, IM2, LEAF));
  }

  @Test
  void hintFailures() {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class, () -> this.builder.build(id(LEAF),
        OPTIONS.withKnownPaths(List.of(ids(TA, IM2), ids(TA, LEAF), ids(TA, IM1)))
            .withHostingEntities(ids(IM2, LEAF)).withExcludedEntities(ids(IM1))));
    assertThat(e.getFailures()).extracting(PathFailure::getReason).containsExactly(
        PathFailure.Reason.FETCH_FAILED, PathFailure.Reason.INVALID_HINT, PathFailure.Reason.EXCLUDED,
        PathFailure.Reason.FETCH_FAILED, PathFailure.Reason.INVALID_HINT, PathFailure.Reason.EXCLUDED);
  }

  @Test
  void subjectConfigurationInOptions() throws Exception {
    this.federation.subordinate(TA, IM1).hosted(IM1, LEAF, false);
    final var configuration = this.federation.buildEntityConfiguration(id(LEAF));

    final TrustChainBuildResult result =
        this.builder.build(id(LEAF), OPTIONS.withSubjectConfiguration(configuration));
    assertThat(result.getChains().getFirst().getSubjectConfiguration()).isSameAs(configuration);
    assertThat(this.federation.calls()).noneMatch(c -> c.startsWith("ec " + LEAF));

    assertThat(this.builder.build(id(LEAF), TOP_DOWN.withSubjectConfiguration(configuration)).getChains().getFirst()
        .getSubjectConfiguration()).isSameAs(configuration);

    assertThatThrownBy(() -> this.builder.build(id(IM1), OPTIONS.withSubjectConfiguration(configuration)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void requestLimit() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, LEAF);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS.withMaxRequests(3)));
    assertThat(e.isRequestLimitReached()).isTrue();
    assertThat(e.getErrorCode()).isEqualTo(TrustErrorCodes.REQUEST_LIMIT_REACHED);
    assertThat(e.getMessage()).contains("request limit");
    assertThat(this.federation.calls()).hasSize(3);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS.withMaxRequests(5));
    assertThat(result.isRequestLimitReached()).isTrue();
    assertThat(result.getChains()).hasSize(1);
  }

  @Test
  void validationWhileBuilding() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, LEAF)
        .expired(IM1, LEAF);
    final EntityTrust trust = EntityTrust.of("test", this.federation.trusted(TA));
    final TrustChainValidator validator = new TrustChainValidator(TestFederation.CLOCK);

    assertThat(this.builder.build(id(LEAF), OPTIONS).getChains()).hasSize(2);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), TrustChainBuildOptions.of(trust)
        .withKnownPaths(List.of(ids(TA, IM1))).withValidation(validator, trust));
    assertThat(result.isFromHints()).isFalse();
    assertThat(result.getChains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM2));
    assertThat(result.getFailures()).extracting(PathFailure::getReason)
        .containsExactly(PathFailure.Reason.INVALID_CHAIN);
    assertThat(result.getFailures().getFirst().getPath()).isEqualTo(ids(LEAF, IM1, TA));
    assertThat(result.getFailures().getFirst().getMessage()).contains("expired", "'test'");
  }

  @Test
  void validationOptions() {
    final EntityTrust trust = EntityTrust.of("test", this.federation.trusted(TA), this.federation.trusted(TA2));
    final TrustChainValidator validator = new TrustChainValidator(TestFederation.CLOCK);
    assertThat(TrustChainBuildOptions.of(trust).getTrustAnchors()).containsExactly(id(TA), id(TA2));
    assertThat(OPTIONS.withValidation(validator, trust).getValidator()).isSameAs(validator);
    assertThat(OPTIONS.withValidation(validator, trust).withValidation(null, null).getValidationTrust()).isNull();
    assertThatThrownBy(() -> OPTIONS.withValidation(validator, null)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> OPTIONS.withValidation(null, trust)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void invalidArguments() {
    //noinspection HttpUrlsUsage
    assertThatThrownBy(() -> this.builder.build(new EntityID("http://rp.example.com"), OPTIONS))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private static TrustChainConstraints registrationPolicy(final List<String> entityTypes) {
    return new TrustChainConstraints(null, null, null, null,
        List.of(new RegistrationPolicyRule(List.of(URI.create(POLICY)), entityTypes)));
  }

}
