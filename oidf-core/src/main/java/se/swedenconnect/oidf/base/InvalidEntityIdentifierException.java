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

/**
 * Exception for an entity identifier that does not follow OpenID Federation 1.0, Section 1.2. Its error code is
 * {@link ErrorCodes#INVALID_ENTITY_IDENTIFIER}.
 *
 * @author Martin Lindström
 */
public class InvalidEntityIdentifierException extends FederationValidationException {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /**
   * Constructor.
   *
   * @param message the error message
   */
  public InvalidEntityIdentifierException(final @NonNull String message) {
    super(ErrorCodes.INVALID_ENTITY_IDENTIFIER, message);
  }

  /**
   * Constructor.
   *
   * @param message the error message
   * @param cause the cause
   */
  public InvalidEntityIdentifierException(final @NonNull String message, final @Nullable Throwable cause) {
    super(ErrorCodes.INVALID_ENTITY_IDENTIFIER, message, cause);
  }

}
