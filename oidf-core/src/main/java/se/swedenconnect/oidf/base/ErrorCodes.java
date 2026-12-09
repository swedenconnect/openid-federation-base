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

/**
 * The error codes of {@code oidf-core}. Every {@link FederationException} has an error code, which tells what kind of
 * error it is, for example in an audit log. A code has the form {@code error.oidf.<code>}. The error codes of
 * {@code oidf-trust} are in {@code TrustErrorCodes}.
 *
 * @author Martin Lindström
 */
public final class ErrorCodes {

  /** An error without a code of its own, for example an unexpected exception that is caught. */
  public static final String GENERAL = "error.oidf.general";

  /** An entity identifier that does not follow OpenID Federation 1.0, Section 1.2. */
  public static final String INVALID_ENTITY_IDENTIFIER = "error.oidf.invalid-entity-identifier";

  /** Data that is not a JSON object or array, or an element of the wrong type. */
  public static final String INVALID_JSON = "error.oidf.invalid-json";

  /** Not a signed JWT, the wrong {@code typ}, a missing {@code kid} or invalid claims. */
  public static final String INVALID_JWT = "error.oidf.invalid-jwt";

  /** No key with the {@code kid}, a key that cannot verify the signature, or an invalid signature. */
  public static final String INVALID_SIGNATURE = "error.oidf.invalid-signature";

  /** A statement that is issued in the future, or has expired. */
  public static final String INVALID_TIME = "error.oidf.invalid-time";

  /** Not a JWK Set, a JWK Set with a private key, no keys published, or keys without {@code use}. */
  public static final String INVALID_JWKS = "error.oidf.invalid-jwks";

  /** A trust mark with the wrong issuer, subject or type, or a broken delegation. */
  public static final String INVALID_TRUST_MARK = "error.oidf.invalid-trust-mark";

  /** A statement of the entity's own could not be signed. */
  public static final String SIGNING_FAILED = "error.oidf.signing-failed";

  /** A fetch got an HTTP status that is not a success. */
  public static final String FETCH_HTTP_STATUS = "error.oidf.fetch-http-status";

  /** A fetch timed out. */
  public static final String FETCH_TIMEOUT = "error.oidf.fetch-timeout";

  /** A fetch could not connect, or the connection failed. */
  public static final String FETCH_CONNECTION_ERROR = "error.oidf.fetch-connection-error";

  /** A fetch got a response that could not be used. */
  public static final String FETCH_INVALID_RESPONSE = "error.oidf.fetch-invalid-response";

  /** The entity publishes no usable endpoint for a fetch. */
  public static final String FETCH_NO_ENDPOINT = "error.oidf.fetch-no-endpoint";

  /** The endpoint requires client authentication that cannot be given. */
  public static final String FETCH_AUTHENTICATION_REQUIRED = "error.oidf.fetch-authentication-required";

  /**
   * Hidden constructor.
   */
  private ErrorCodes() {
  }

  /**
   * Gives the error code of an exception: the code of a {@link FederationException}, or {@link #GENERAL} for any other
   * exception.
   *
   * @param exception the exception, or {@code null}
   * @return the error code
   */
  public static @NonNull String of(final @Nullable Throwable exception) {
    return exception instanceof final FederationException e ? e.getErrorCode() : GENERAL;
  }

}
