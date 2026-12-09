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

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.LibraryVersion;
import se.swedenconnect.oidf.base.trust.PathFailure;

import java.io.Serial;
import java.util.List;
import java.util.Objects;

/**
 * Exception for an entity that cannot be resolved: no valid trust chain was found, or the metadata of none of the
 * valid chains could be resolved.
 *
 * @author Martin Lindström
 */
public class EntityResolutionException extends FederationException {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /** The paths that were given up while building trust chains. */
  private final List<PathFailure> pathFailures;

  /** Why the metadata of the valid chains could not be resolved. */
  private final List<MetadataResolutionException> metadataFailures;

  /** Whether the chain build stopped because the request limit was reached. */
  private final boolean requestLimitReached;

  /**
   * Constructor.
   *
   * @param errorCode the error code
   * @param message the message
   * @param pathFailures the paths that were given up while building trust chains
   * @param metadataFailures why the metadata of the valid chains could not be resolved
   */
  public EntityResolutionException(final @NonNull String errorCode, final @NonNull String message,
      final @NonNull List<PathFailure> pathFailures,
      final @NonNull List<MetadataResolutionException> metadataFailures) {
    this(errorCode, message, pathFailures, metadataFailures, false);
  }

  /**
   * Constructor.
   *
   * @param errorCode the error code
   * @param message the message
   * @param pathFailures the paths that were given up while building trust chains
   * @param metadataFailures why the metadata of the valid chains could not be resolved
   * @param requestLimitReached whether the chain build stopped because the request limit was reached
   */
  public EntityResolutionException(final @NonNull String errorCode, final @NonNull String message,
      final @NonNull List<PathFailure> pathFailures, final @NonNull List<MetadataResolutionException> metadataFailures,
      final boolean requestLimitReached) {
    super(errorCode, message);
    this.pathFailures = List.copyOf(Objects.requireNonNull(pathFailures, "pathFailures must not be null"));
    this.metadataFailures = List.copyOf(Objects.requireNonNull(metadataFailures, "metadataFailures must not be null"));
    this.requestLimitReached = requestLimitReached;
  }

  /**
   * Tells whether the chain build stopped because the request limit was reached, so that the search did not finish.
   *
   * @return whether the request limit was reached
   */
  public boolean isRequestLimitReached() {
    return this.requestLimitReached;
  }

  /**
   * Gets the paths that were given up while building trust chains.
   *
   * @return the path failures, which may be empty
   */
  public @NonNull List<PathFailure> getPathFailures() {
    return this.pathFailures;
  }

  /**
   * Gets why the metadata of the valid trust chains could not be resolved, one for each chain.
   *
   * @return the metadata failures, empty if no valid trust chain was found
   */
  public @NonNull List<MetadataResolutionException> getMetadataFailures() {
    return this.metadataFailures;
  }

}
