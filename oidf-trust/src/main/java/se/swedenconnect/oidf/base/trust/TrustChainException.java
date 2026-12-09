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
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.LibraryVersion;

import java.io.Serial;
import java.util.List;
import java.util.Objects;

/**
 * Exception for a build of trust chains that found no chain. It holds the paths that were given up, which tell why,
 * for example to decide whether to retry after a fetch error (OpenID Federation 1.0, Section 10.5). Its error code is
 * {@link TrustErrorCodes#REQUEST_LIMIT_REACHED} if the build stopped at the request limit, and otherwise
 * {@link TrustErrorCodes#NO_TRUST_CHAIN}.
 *
 * @author Martin Lindström
 */
public class TrustChainException extends FederationException {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /** The paths that were given up. */
  private final List<PathFailure> failures;

  /** Whether the build stopped at the maximum number of requests. */
  private final boolean requestLimitReached;

  /**
   * Constructor.
   *
   * @param message the message
   * @param failures the paths that were given up
   * @param requestLimitReached whether the build stopped at the maximum number of requests
   */
  public TrustChainException(final @NonNull String message, final @NonNull List<PathFailure> failures,
      final boolean requestLimitReached) {
    super(requestLimitReached ? TrustErrorCodes.REQUEST_LIMIT_REACHED : TrustErrorCodes.NO_TRUST_CHAIN, message);
    this.failures = List.copyOf(Objects.requireNonNull(failures, "failures must not be null"));
    this.requestLimitReached = requestLimitReached;
  }

  /**
   * Gets the paths that were given up.
   *
   * @return the path failures, which are empty if there was no path to follow
   */
  public @NonNull List<PathFailure> getFailures() {
    return this.failures;
  }

  /**
   * Tells whether the build stopped at the maximum number of requests before any chain was found.
   *
   * @return whether the request limit was reached
   */
  public boolean isRequestLimitReached() {
    return this.requestLimitReached;
  }

}
