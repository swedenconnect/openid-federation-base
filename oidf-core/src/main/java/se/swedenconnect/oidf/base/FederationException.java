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
package se.swedenconnect.oidf.base;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.util.Objects;

/**
 * Base class for the checked exceptions of the OpenID Federation base libraries. Each exception has an error code,
 * which tells what kind of error it is, see {@link ErrorCodes}.
 *
 * @author Martin Lindström
 */
public abstract class FederationException extends Exception {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /** The error code. */
  private final String errorCode;

  /**
   * Constructor.
   *
   * @param errorCode the error code
   * @param message the error message
   */
  protected FederationException(final @NonNull String errorCode, final @NonNull String message) {
    this(errorCode, message, null);
  }

  /**
   * Constructor.
   *
   * @param errorCode the error code
   * @param message the error message
   * @param cause the cause
   */
  protected FederationException(final @NonNull String errorCode, final @NonNull String message,
      final @Nullable Throwable cause) {
    super(message, cause);
    this.errorCode = Objects.requireNonNull(errorCode, "errorCode must not be null");
  }

  /**
   * Gets the error code, which tells what kind of error this is.
   *
   * @return the error code, for example {@code error.oidf.invalid-signature}
   */
  public @NonNull String getErrorCode() {
    return this.errorCode;
  }

}
