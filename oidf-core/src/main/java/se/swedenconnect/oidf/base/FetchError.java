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
import java.io.Serializable;
import java.util.Objects;

/**
 * Describes why a fetch of federation data failed.
 *
 * @param type the kind of failure
 * @param httpStatus the HTTP status code, for {@link Type#HTTP_STATUS}
 * @param errorCode the {@code error} code of an error response (OpenID Federation 1.0, Section 8.9), for
 *     {@link Type#HTTP_STATUS}, or {@code null} if the response had none
 * @param message a description of the failure, for logging
 * @author Martin Lindström
 */
public record FetchError(@NonNull Type type, @Nullable Integer httpStatus, @Nullable String errorCode,
    @NonNull String message) implements Serializable {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /**
   * The kinds of fetch failures, each with its error code.
   */
  public enum Type {

    /** The server responded with an HTTP status that is not a success. */
    HTTP_STATUS(ErrorCodes.FETCH_HTTP_STATUS),

    /** The request timed out. */
    TIMEOUT(ErrorCodes.FETCH_TIMEOUT),

    /** No connection could be made, or the connection failed. */
    CONNECTION_ERROR(ErrorCodes.FETCH_CONNECTION_ERROR),

    /** The response could not be used, for example a statement that could not be parsed or had the wrong type. */
    INVALID_RESPONSE(ErrorCodes.FETCH_INVALID_RESPONSE),

    /**
     * The entity publishes no usable endpoint for the request: its Entity Configuration has no such endpoint in its
     * federation entity metadata, or the value is not an {@code https} URL.
     */
    NO_ENDPOINT(ErrorCodes.FETCH_NO_ENDPOINT),

    /**
     * The endpoint requires client authentication, and the client's authentication callback cannot give it. The
     * request is not sent.
     */
    AUTHENTICATION_REQUIRED(ErrorCodes.FETCH_AUTHENTICATION_REQUIRED);

    /** The error code. */
    private final String errorCode;

    /**
     * Constructor.
     *
     * @param errorCode the error code
     */
    Type(final @NonNull String errorCode) {
      this.errorCode = errorCode;
    }

    /**
     * Gets the error code of this kind of failure, see {@link ErrorCodes}. Not to be confused with the {@code error}
     * code of an error response, which {@link FetchError#errorCode()} gives.
     *
     * @return the error code
     */
    public @NonNull String getErrorCode() {
      return this.errorCode;
    }
  }

  /**
   * Constructor.
   *
   * @param type the kind of failure
   * @param httpStatus the HTTP status code, required for {@link Type#HTTP_STATUS}
   * @param errorCode the {@code error} code of an error response, or {@code null}
   * @param message a description of the failure
   * @throws IllegalArgumentException if the HTTP status code is missing for {@link Type#HTTP_STATUS}
   */
  public FetchError {
    Objects.requireNonNull(type, "type must not be null");
    Objects.requireNonNull(message, "message must not be null");
    if (type == Type.HTTP_STATUS && httpStatus == null) {
      throw new IllegalArgumentException("httpStatus is required for " + Type.HTTP_STATUS);
    }
  }

  /**
   * Creates an error for an HTTP status that is not a success.
   *
   * @param httpStatus the HTTP status code
   * @param message a description of the failure
   * @return the error
   */
  public static @NonNull FetchError httpStatus(final int httpStatus, final @NonNull String message) {
    return httpStatus(httpStatus, null, message);
  }

  /**
   * Creates an error for an HTTP status that is not a success, with the {@code error} code of the response.
   *
   * @param httpStatus the HTTP status code
   * @param errorCode the {@code error} code of the response, or {@code null}
   * @param message a description of the failure
   * @return the error
   */
  public static @NonNull FetchError httpStatus(final int httpStatus, final @Nullable String errorCode,
      final @NonNull String message) {
    return new FetchError(Type.HTTP_STATUS, httpStatus, errorCode, message);
  }

  /**
   * Creates an error for a request that timed out.
   *
   * @param message a description of the failure
   * @return the error
   */
  public static @NonNull FetchError timeout(final @NonNull String message) {
    return new FetchError(Type.TIMEOUT, null, null, message);
  }

  /**
   * Creates an error for a connection that could not be made or failed.
   *
   * @param message a description of the failure
   * @return the error
   */
  public static @NonNull FetchError connectionError(final @NonNull String message) {
    return new FetchError(Type.CONNECTION_ERROR, null, null, message);
  }

  /**
   * Creates an error for a response that could not be used.
   *
   * @param message a description of the failure
   * @return the error
   */
  public static @NonNull FetchError invalidResponse(final @NonNull String message) {
    return new FetchError(Type.INVALID_RESPONSE, null, null, message);
  }

  /**
   * Creates an error for an entity that publishes no usable endpoint for the request.
   *
   * @param message a description of the failure
   * @return the error
   */
  public static @NonNull FetchError noEndpoint(final @NonNull String message) {
    return new FetchError(Type.NO_ENDPOINT, null, null, message);
  }

  /**
   * Creates an error for an endpoint that requires client authentication that the client cannot give.
   *
   * @param message a description of the failure
   * @return the error
   */
  public static @NonNull FetchError authenticationRequired(final @NonNull String message) {
    return new FetchError(Type.AUTHENTICATION_REQUIRED, null, null, message);
  }

  /**
   * Gives a description for logging, for example {@code HTTP_STATUS (404): Not found}.
   */
  @Override
  public @NonNull String toString() {
    return this.httpStatus != null
        ? "%s (%d): %s".formatted(this.type, this.httpStatus, this.message)
        : "%s: %s".formatted(this.type, this.message);
  }

}
