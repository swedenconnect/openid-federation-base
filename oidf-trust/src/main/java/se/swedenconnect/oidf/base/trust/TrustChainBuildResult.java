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
 * The result of a build of trust chains that found at least one chain. It is created by {@link TrustChainBuilder}.
 *
 * @author Martin Lindström
 */
public final class TrustChainBuildResult {

  /** The chains found. */
  private final List<TrustChain> chains;

  /** The paths that were given up. */
  private final List<PathFailure> failures;

  /** Whether the build stopped at the maximum number of requests. */
  private final boolean requestLimitReached;

  /** Whether the chains were found by following the hints. */
  private final boolean fromHints;

  /**
   * Constructor.
   *
   * @param chains the chains found, not empty
   * @param failures the paths that were given up
   * @param requestLimitReached whether the build stopped at the maximum number of requests
   * @param fromHints whether the chains were found by following the hints
   * @throws IllegalArgumentException if there are no chains
   */
  TrustChainBuildResult(final @NonNull List<TrustChain> chains, final @NonNull List<PathFailure> failures,
      final boolean requestLimitReached, final boolean fromHints) {
    this.chains = List.copyOf(Objects.requireNonNull(chains, "chains must not be null"));
    this.failures = List.copyOf(Objects.requireNonNull(failures, "failures must not be null"));
    if (this.chains.isEmpty()) {
      throw new IllegalArgumentException("A result must have at least one chain");
    }
    this.requestLimitReached = requestLimitReached;
    this.fromHints = fromHints;
  }

  /**
   * Gets the chains found, shortest first (OpenID Federation 1.0, Section 10.3). Chains of the same length are in the
   * order they were found.
   *
   * @return the chains, never empty
   */
  public @NonNull List<TrustChain> getChains() {
    return this.chains;
  }

  /**
   * Gets the paths that were given up.
   *
   * @return the path failures, which may be empty
   */
  public @NonNull List<PathFailure> getFailures() {
    return this.failures;
  }

  /**
   * Tells whether the build stopped at the maximum number of requests, so that chains may have been missed.
   *
   * @return whether the request limit was reached
   */
  public boolean isRequestLimitReached() {
    return this.requestLimitReached;
  }

  /**
   * Tells whether the chains were found by following the hints of the build options, in which case the build did
   * not search further.
   *
   * @return whether the chains came from the hints
   */
  public boolean isFromHints() {
    return this.fromHints;
  }

}
