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

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;
import static se.swedenconnect.oidf.base.trust.TestFederation.ids;

/**
 * Test cases for {@link TrustChainBuildOptions}.
 *
 * @author Martin Lindström
 */
class TrustChainBuildOptionsTest {

  private static final String TA = "https://ta.example.com";

  private static final String IM = "https://im.example.com";

  @Test
  void defaults() {
    final TrustChainBuildOptions options = TrustChainBuildOptions.of(id(TA));
    assertThat(options.getTrustAnchors()).containsExactly(id(TA));
    assertThat(options.getDirection()).isEqualTo(TrustChainBuildOptions.Direction.BOTTOM_UP);
    assertThat(options.getHostingEntities()).isEmpty();
    assertThat(options.getKnownPaths()).isEmpty();
    assertThat(options.getExcludedEntities()).isEmpty();
    assertThat(options.getSubjectConfiguration()).isNull();
    assertThat(options.getMaxPathLength()).isEqualTo(TrustChainBuildOptions.DEFAULT_MAX_PATH_LENGTH);
    assertThat(options.getMaxRequests()).isEqualTo(TrustChainBuildOptions.DEFAULT_MAX_REQUESTS);
  }

  @Test
  void withMethodsGiveCopies() {
    final TrustChainBuildOptions options = TrustChainBuildOptions.of(id(TA));
    final TrustChainBuildOptions changed = options.withDirection(TrustChainBuildOptions.Direction.TOP_DOWN)
        .withHostingEntities(ids(IM)).withKnownPaths(List.of(ids(TA, IM))).withExcludedEntities(ids(IM))
        .withMaxPathLength(0).withMaxRequests(1);
    assertThat(options.getDirection()).isEqualTo(TrustChainBuildOptions.Direction.BOTTOM_UP);
    assertThat(changed.getDirection()).isEqualTo(TrustChainBuildOptions.Direction.TOP_DOWN);
    assertThat(changed.getHostingEntities()).containsExactly(id(IM));
    assertThat(changed.getKnownPaths()).containsExactly(ids(TA, IM));
    assertThat(changed.getExcludedEntities()).containsExactly(id(IM));
    assertThat(changed.getMaxPathLength()).isZero();
    assertThat(changed.getMaxRequests()).isEqualTo(1);
  }

  @Test
  void invalidOptions() {
    final TrustChainBuildOptions options = TrustChainBuildOptions.of(id(TA));
    assertThatThrownBy(() -> TrustChainBuildOptions.of(List.of())).isInstanceOf(IllegalArgumentException.class);
    //noinspection HttpUrlsUsage
    assertThatThrownBy(() -> TrustChainBuildOptions.of(id("http://ta.example.com")))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> options.withKnownPaths(List.of(List.of())))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> options.withKnownPaths(List.of(ids(IM, TA))))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Trust Anchors");
    assertThatThrownBy(() -> options.withKnownPaths(List.of(ids(TA, IM, IM))))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("twice");
    assertThatThrownBy(() -> options.withMaxPathLength(-1)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> options.withMaxRequests(0)).isInstanceOf(IllegalArgumentException.class);
  }

}
