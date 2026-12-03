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
package se.swedenconnect.oidf.base.client.auth;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Map;
import java.util.Objects;

/**
 * The client authentication of a request, given by a {@link ClientAuthenticationCallback}: the method, the HTTP headers
 * to send, and the parameters to add to the POST body. Mutual TLS is set up in the HTTP client; its authentication only
 * adds {@code client_id}.
 *
 * @author Martin Lindström
 */
public final class ClientAuthentication {

  /** The method. */
  private final String method;

  /** The HTTP headers. */
  private final Map<String, String> headers;

  /** The body parameters. */
  private final Map<String, String> parameters;

  /**
   * Constructor.
   *
   * @param method the method, as named in the {@code *_auth_methods} metadata, for example {@code private_key_jwt}
   * @param headers the HTTP headers to send, for example {@code Authorization}, or {@code null} for none
   * @param parameters the parameters to add to the POST body, or {@code null} for none
   */
  public ClientAuthentication(final @NonNull String method, final @Nullable Map<String, String> headers,
      final @Nullable Map<String, String> parameters) {
    this.method = Objects.requireNonNull(method, "method must not be null");
    this.headers = headers != null ? Map.copyOf(headers) : Map.of();
    this.parameters = parameters != null ? Map.copyOf(parameters) : Map.of();
  }

  /**
   * Gets the method.
   *
   * @return the method
   */
  public @NonNull String getMethod() {
    return this.method;
  }

  /**
   * Gets the HTTP headers to send.
   *
   * @return the headers, which may be empty
   */
  public @NonNull Map<String, String> getHeaders() {
    return this.headers;
  }

  /**
   * Gets the parameters to add to the POST body.
   *
   * @return the parameters, which may be empty
   */
  public @NonNull Map<String, String> getParameters() {
    return this.parameters;
  }

  /**
   * Gives the method, without the values, which are secret.
   */
  @Override
  public @NonNull String toString() {
    return "ClientAuthentication[%s]".formatted(this.method);
  }

}
