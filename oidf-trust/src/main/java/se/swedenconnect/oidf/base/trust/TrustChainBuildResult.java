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

import org.jspecify.annotations.NonNull;

import java.util.List;
import java.util.Objects;

/**
 * The result of a build of trust chains that found at least one chain.
 *
 * @param chains the chains found, shortest first (OpenID Federation 1.0, Section 10.3), never empty; chains of the
 *     same length are in the order they were found
 * @param failures the paths that were given up, may be empty
 * @param requestLimitReached whether the build stopped at the maximum number of requests, so that chains may have
 *     been missed
 * @param fromHints whether the chains were found by following the hints of the build options, in which case the
 *     build did not search further
 * @author Martin Lindström
 */
public record TrustChainBuildResult(@NonNull List<TrustChain> chains, @NonNull List<PathFailure> failures,
    boolean requestLimitReached, boolean fromHints) {

  /**
   * Constructor.
   *
   * @param chains the chains found, not empty
   * @param failures the paths that were given up
   * @param requestLimitReached whether the build stopped at the maximum number of requests
   * @param fromHints whether the chains were found by following the hints
   * @throws IllegalArgumentException if there are no chains
   */
  public TrustChainBuildResult {
    chains = List.copyOf(Objects.requireNonNull(chains, "chains must not be null"));
    failures = List.copyOf(Objects.requireNonNull(failures, "failures must not be null"));
    if (chains.isEmpty()) {
      throw new IllegalArgumentException("A result must have at least one chain");
    }
  }

}
