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
package se.swedenconnect.oidf.base.trust.validation;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.LibraryVersion;

import java.io.Serial;

/**
 * Exception for a trust chain that is not valid.
 *
 * @author Martin Lindström
 */
public class TrustChainValidationException extends FederationValidationException {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /**
   * Constructor.
   *
   * @param errorCode the error code
   * @param message the error message
   */
  public TrustChainValidationException(final @NonNull String errorCode, final @NonNull String message) {
    super(errorCode, message);
  }

  /**
   * Constructor.
   *
   * @param errorCode the error code, the code of the cause when it has one
   * @param message the error message
   * @param cause the cause
   */
  public TrustChainValidationException(final @NonNull String errorCode, final @NonNull String message,
      final @Nullable Throwable cause) {
    super(errorCode, message, cause);
  }

}
