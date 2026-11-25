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
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.trust.TrustChainBuildOptions.Direction;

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

  private static final TrustChainBuildOptions OPTIONS = TrustChainBuildOptions.of(id(TA));

  private static final TrustChainBuildOptions TOP_DOWN = OPTIONS.withDirection(Direction.TOP_DOWN);

  private final TestFederation federation = new TestFederation();

  private final TrustChainBuilder builder = new TrustChainBuilder(this.federation);

  @Test
  void bottomUp() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS);
    assertThat(result.chains()).hasSize(1);
    assertThat(result.failures()).isEmpty();
    assertThat(result.fromHints()).isFalse();
    assertThat(result.requestLimitReached()).isFalse();

    final TrustChain chain = result.chains().getFirst();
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
    assertThat(result.chains()).extracting(TrustChain::getLength).containsExactly(3, 4);
  }

  @Test
  void subjectIsTrustAnchor() throws Exception {
    this.federation.subordinate(TA, IM1);
    for (final TrustChainBuildOptions options : List.of(OPTIONS, TOP_DOWN)) {
      final TrustChain chain = this.builder.build(id(TA), options).chains().getFirst();
      assertThat(chain.getLength()).isEqualTo(1);
      assertThat(chain.getStatements()).containsExactly(chain.getTrustAnchorConfiguration());
      assertThat(chain.getIntermediates()).isEmpty();
    }
  }

  @Test
  void severalTrustAnchors() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA2, LEAF);

    assertThat(this.builder.build(id(LEAF), TrustChainBuildOptions.of(id(TA), id(TA2))).chains())
        .extracting(c -> c.getTrustAnchor().getValue()).containsExactly(TA2, TA);
    assertThat(this.builder.build(id(LEAF), TrustChainBuildOptions.of(id(TA), id(TA2))
        .withDirection(Direction.TOP_DOWN)).chains())
        .extracting(c -> c.getTrustAnchor().getValue()).containsExactly(TA2, TA);

    final TrustChainBuildResult onlyTa = this.builder.build(id(LEAF), OPTIONS);
    assertThat(onlyTa.chains()).extracting(c -> c.getTrustAnchor().getValue()).containsExactly(TA);
    assertThat(onlyTa.failures()).extracting(PathFailure::reason).containsExactly(PathFailure.Reason.NO_TRUST_ANCHOR);
  }

  @Test
  void pathStopsAtTrustAnchor() throws Exception {
    this.federation.subordinate(TA2, TA).subordinate(TA, LEAF);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS);
    assertThat(result.chains()).extracting(TrustChain::getLength).containsExactly(3);
    assertThat(this.federation.calls()).noneMatch(c -> c.contains(TA2));
  }

  @Test
  void loop() {
    this.federation.subordinate(IM1, LEAF).subordinate(IM2, IM1).subordinate(IM1, IM2);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS));
    assertThat(e.getFailures()).extracting(PathFailure::reason).containsExactly(PathFailure.Reason.LOOP);
    assertThat(e.getFailures().getFirst().path()).isEqualTo(ids(LEAF, IM1, IM2, IM1));
    assertThat(e.isRequestLimitReached()).isFalse();
  }

  @Test
  void maxPathLength() throws Exception {
    this.federation.subordinate(TA, IM2).subordinate(IM2, IM1).subordinate(IM1, LEAF);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS.withMaxPathLength(1)));
    assertThat(e.getFailures()).extracting(PathFailure::reason).containsExactly(PathFailure.Reason.MAX_PATH_LENGTH);
    assertThat(e.getFailures().getFirst().entity()).isEqualTo(id(IM2));

    assertThat(this.builder.build(id(LEAF), OPTIONS.withMaxPathLength(2)).chains()).hasSize(1);
    assertThat(this.builder.build(id(LEAF), TOP_DOWN.withMaxPathLength(2)).chains()).hasSize(1);
    assertThatThrownBy(() -> this.builder.build(id(LEAF), TOP_DOWN.withMaxPathLength(1)))
        .isInstanceOf(TrustChainException.class);
  }

  @Test
  void brokenPathIsSkipped() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, LEAF)
        .unavailable(IM1);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS);
    assertThat(result.chains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM2));
    assertThat(result.failures()).hasSize(1);
    final PathFailure failure = result.failures().getFirst();
    assertThat(failure.reason()).isEqualTo(PathFailure.Reason.FETCH_FAILED);
    assertThat(failure.entity()).isEqualTo(id(IM1));
    assertThat(failure.path()).isEqualTo(ids(LEAF, IM1));
    assertThat(failure.fetchError()).isNotNull();
    assertThat(failure.fetchError().type()).isEqualTo(FetchError.Type.CONNECTION_ERROR);
  }

  @Test
  void superiorThatDoesNotKnowTheSubject() {
    this.federation.subordinate(TA, IM1).subordinate(IM1, OTHER).authorityHint(LEAF, IM1).authorityHint(LEAF, TA)
        .wrongStatementSubject(TA, LEAF, IM2);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS));
    assertThat(e.getFailures()).extracting(PathFailure::reason)
        .containsExactly(PathFailure.Reason.FETCH_FAILED, PathFailure.Reason.INVALID_STATEMENT);
    assertThat(e.getFailures().getFirst().fetchError().errorCode()).isEqualTo("not_found");
  }

  @Test
  void constraints() throws Exception {
    this.federation.subordinate(TA, IM1, new TrustChainConstraints(0, null, null, null)).subordinate(IM1, LEAF);
    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS));
    assertThat(e.getFailures()).extracting(PathFailure::reason).containsExactly(PathFailure.Reason.CONSTRAINTS);
    assertThat(e.getFailures().getFirst().message()).contains("max_path_length");
  }

  @Test
  void namingConstraints() throws Exception {
    this.federation.subordinate(TA, IM1, new TrustChainConstraints(null, List.of(".example.com"), null, null))
        .subordinate(IM1, LEAF)
        .subordinate(TA, IM2, new TrustChainConstraints(null, null, List.of("rp.example.com"), null))
        .subordinate(IM2, LEAF);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS);
    assertThat(result.chains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM1));
    assertThat(result.failures()).extracting(PathFailure::reason).containsExactly(PathFailure.Reason.CONSTRAINTS);
    assertThat(result.failures().getFirst().message()).contains("excluded");
  }

  @Test
  void excludedEntities() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, LEAF);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS.withExcludedEntities(ids(IM1)));
    assertThat(result.chains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM2));
    assertThat(result.failures()).extracting(PathFailure::reason).containsExactly(PathFailure.Reason.EXCLUDED);
    assertThat(this.federation.calls()).noneMatch(c -> c.contains(IM1));

    assertThat(this.builder.build(id(LEAF), TOP_DOWN.withExcludedEntities(ids(IM1))).chains())
        .extracting(TrustChain::getIntermediates).containsExactly(ids(IM2));

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS.withExcludedEntities(ids(LEAF))));
    assertThat(e.getFailures()).extracting(PathFailure::reason).containsExactly(PathFailure.Reason.EXCLUDED);
  }

  @Test
  void hostedSubjectIsNotFoundBottomUp() {
    this.federation.subordinate(TA, IM1).hosted(IM1, LEAF, false);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), OPTIONS));
    assertThat(e.getFailures()).extracting(PathFailure::reason).containsExactly(PathFailure.Reason.FETCH_FAILED);
    assertThat(e.getMessage()).contains(LEAF);
  }

  @ParameterizedTest
  @ValueSource(booleans = { false, true })
  void topDownWithEcLocation(final boolean dataUrl) throws Exception {
    this.federation.subordinate(TA, IM1).hosted(IM1, LEAF, dataUrl).subordinate(TA, IM2).subordinate(IM2, OTHER);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), TOP_DOWN);
    final TrustChain chain = result.chains().getFirst();
    assertThat(result.chains()).hasSize(1);
    assertThat(chain.getIntermediates()).containsExactly(id(IM1));
    assertThat(chain.getSubjectConfiguration().getSubject()).isEqualTo(id(LEAF));
    assertThat(result.failures()).isEmpty();
    assertThat(this.federation.calls()).contains("list " + IM2).anyMatch(c -> c.startsWith("ec " + LEAF + " "));
  }

  @Test
  void topDownSearchesTheWholeTree() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, LEAF)
        .subordinate(IM2, IM1);

    assertThat(this.builder.build(id(LEAF), TOP_DOWN).chains()).extracting(TrustChain::getIntermediates)
        .containsExactly(ids(IM1), ids(IM2), ids(IM1, IM2));
  }

  @Test
  void topDownWithoutIntermediateFilter() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, OTHER)
        .noIntermediateFilter(TA);

    assertThat(this.builder.build(id(LEAF), TOP_DOWN).chains()).hasSize(1);
    assertThat(this.federation.calls()).contains("list-intermediates " + TA, "ec " + OTHER)
        .doesNotContain("list " + OTHER);
  }

  @Test
  void topDownNotFound() {
    this.federation.subordinate(TA, IM1).subordinate(TA2, IM2);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class,
        () -> this.builder.build(id(LEAF), TrustChainBuildOptions.of(id(TA), id(TA2))
            .withDirection(Direction.TOP_DOWN)));
    assertThat(e.getFailures()).extracting(PathFailure::reason)
        .containsExactly(PathFailure.Reason.NOT_FOUND, PathFailure.Reason.NOT_FOUND);
    assertThat(e.getFailures()).extracting(PathFailure::entity).containsExactly(id(TA), id(TA2));
  }

  @Test
  void topDownPrunesOnConstraints() {
    this.federation.subordinate(TA, IM1, new TrustChainConstraints(null, List.of(".example.org"), null, null))
        .subordinate(IM1, LEAF);

    assertThatThrownBy(() -> this.builder.build(id(LEAF), TOP_DOWN)).isInstanceOf(TrustChainException.class);
    assertThat(this.federation.calls()).doesNotContain("list " + IM1);
  }

  @Test
  void topDownBrokenBranch() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2).subordinate(IM2, OTHER)
        .unavailable(IM2);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), TOP_DOWN);
    assertThat(result.chains()).hasSize(1);
    assertThat(result.failures()).extracting(PathFailure::entity).containsExactly(id(IM2));
    assertThat(result.failures().getFirst().path()).isEqualTo(ids(TA, IM2));
  }

  @Test
  void hostingEntityHint() throws Exception {
    this.federation.subordinate(TA, IM1).hosted(IM1, LEAF, false).subordinate(TA, IM2);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS.withHostingEntities(ids(IM1)));
    assertThat(result.fromHints()).isTrue();
    assertThat(result.chains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM1));
    assertThat(this.federation.calls()).noneMatch(c -> c.startsWith("list"));

    final TrustChainBuildResult direct = this.builder.build(id(IM1), OPTIONS.withHostingEntities(ids(TA)));
    assertThat(direct.chains()).extracting(TrustChain::getLength).containsExactly(3);
  }

  @Test
  void knownPathHint() throws Exception {
    this.federation.subordinate(TA, IM2).subordinate(IM2, IM1).subordinate(IM1, LEAF).subordinate(TA, LEAF);

    final TrustChainBuildResult result =
        this.builder.build(id(LEAF), OPTIONS.withKnownPaths(List.of(ids(TA, IM2, IM1))));
    assertThat(result.fromHints()).isTrue();
    assertThat(result.chains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM1, IM2));
  }

  @Test
  void brokenHintFallsBack() throws Exception {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2);

    final TrustChainBuildResult result =
        this.builder.build(id(LEAF), OPTIONS.withKnownPaths(List.of(ids(TA, IM2))));
    assertThat(result.fromHints()).isFalse();
    assertThat(result.chains()).extracting(TrustChain::getIntermediates).containsExactly(ids(IM1));
    assertThat(result.failures()).extracting(PathFailure::path).containsExactly(ids(TA, IM2, LEAF));
  }

  @Test
  void hintFailures() {
    this.federation.subordinate(TA, IM1).subordinate(IM1, LEAF).subordinate(TA, IM2);

    final TrustChainException e = catchThrowableOfType(TrustChainException.class, () -> this.builder.build(id(LEAF),
        OPTIONS.withKnownPaths(List.of(ids(TA, IM2), ids(TA, LEAF), ids(TA, IM1)))
            .withHostingEntities(ids(IM2, LEAF)).withExcludedEntities(ids(IM1))));
    assertThat(e.getFailures()).extracting(PathFailure::reason).containsExactly(
        PathFailure.Reason.FETCH_FAILED, PathFailure.Reason.INVALID_HINT, PathFailure.Reason.EXCLUDED,
        PathFailure.Reason.FETCH_FAILED, PathFailure.Reason.INVALID_HINT, PathFailure.Reason.EXCLUDED);
  }

  @Test
  void subjectConfigurationInOptions() throws Exception {
    this.federation.subordinate(TA, IM1).hosted(IM1, LEAF, false);
    final var configuration = this.federation.buildEntityConfiguration(id(LEAF));

    final TrustChainBuildResult result =
        this.builder.build(id(LEAF), OPTIONS.withSubjectConfiguration(configuration));
    assertThat(result.chains().getFirst().getSubjectConfiguration()).isSameAs(configuration);
    assertThat(this.federation.calls()).noneMatch(c -> c.startsWith("ec " + LEAF));

    assertThat(this.builder.build(id(LEAF), TOP_DOWN.withSubjectConfiguration(configuration)).chains().getFirst()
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
    assertThat(e.getMessage()).contains("request limit");
    assertThat(this.federation.calls()).hasSize(3);

    final TrustChainBuildResult result = this.builder.build(id(LEAF), OPTIONS.withMaxRequests(5));
    assertThat(result.requestLimitReached()).isTrue();
    assertThat(result.chains()).hasSize(1);
  }

  @Test
  void invalidArguments() {
    assertThatThrownBy(() -> this.builder.build(new EntityID("http://rp.example.com"), OPTIONS))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new TrustChainBuilder(null)).isInstanceOf(NullPointerException.class);
  }

}
