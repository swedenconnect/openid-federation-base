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
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.LibraryVersion;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;

import java.io.Serial;

/**
 * Exception for a trust chain whose metadata cannot be resolved: a constraint is not satisfied, a metadata policy
 * cannot be parsed or combined, or the metadata does not comply with the policy. The trust chain is then not valid
 * (OpenID Federation 1.0, Sections 6.1.4 and 6.2). Its error code is
 * {@link TrustErrorCodes#METADATA_RESOLUTION_FAILED}.
 *
 * @author Martin Lindström
 */
public class MetadataResolutionException extends FederationValidationException {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /**
   * Constructor.
   *
   * @param message the error message
   */
  public MetadataResolutionException(final @NonNull String message) {
    super(TrustErrorCodes.METADATA_RESOLUTION_FAILED, message);
  }

  /**
   * Constructor.
   *
   * @param message the error message
   * @param cause the cause
   */
  public MetadataResolutionException(final @NonNull String message, final @Nullable Throwable cause) {
    super(TrustErrorCodes.METADATA_RESOLUTION_FAILED, message, cause);
  }

}
