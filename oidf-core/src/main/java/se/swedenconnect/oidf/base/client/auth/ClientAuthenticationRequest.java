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

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.client.FederationEndpoint;

import java.net.URI;
import java.util.List;
import java.util.Objects;

/**
 * What the {@link ClientAuthenticationCallback} is told about a request to an endpoint that accepts or requires client
 * authentication.
 *
 * @author Martin Lindström
 */
public final class ClientAuthenticationRequest {

  /** The endpoint. */
  private final FederationEndpoint endpoint;

  /** The URL of the endpoint. */
  private final URI uri;

  /** The entity whose endpoint is called. */
  private final EntityID entityId;

  /** The authentication methods the endpoint accepts. */
  private final List<String> methods;

  /** The signing algorithms the entity accepts. */
  private final List<JWSAlgorithm> signingAlgorithms;

  /**
   * Constructor.
   *
   * @param endpoint the endpoint
   * @param uri the URL of the endpoint, without the request parameters
   * @param entityId the entity whose endpoint is called, the audience of a {@code private_key_jwt} assertion
   * @param methods the authentication methods the endpoint accepts, from its {@code *_auth_methods} metadata
   * @param signingAlgorithms the signing algorithms the entity accepts, from its
   *     {@code endpoint_auth_signing_alg_values_supported} metadata, empty if it lists none
   */
  public ClientAuthenticationRequest(final @NonNull FederationEndpoint endpoint, final @NonNull URI uri,
      final @NonNull EntityID entityId, final @NonNull List<String> methods,
      final @NonNull List<JWSAlgorithm> signingAlgorithms) {
    this.endpoint = Objects.requireNonNull(endpoint, "endpoint must not be null");
    this.uri = Objects.requireNonNull(uri, "uri must not be null");
    this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
    this.methods = List.copyOf(Objects.requireNonNull(methods, "methods must not be null"));
    this.signingAlgorithms =
        List.copyOf(Objects.requireNonNull(signingAlgorithms, "signingAlgorithms must not be null"));
  }

  /**
   * Gets the endpoint.
   *
   * @return the endpoint
   */
  public @NonNull FederationEndpoint getEndpoint() {
    return this.endpoint;
  }

  /**
   * Gets the URL of the endpoint, without the request parameters.
   *
   * @return the URL
   */
  public @NonNull URI getUri() {
    return this.uri;
  }

  /**
   * Gets the entity whose endpoint is called, the audience of a {@code private_key_jwt} assertion.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Gets the authentication methods the endpoint accepts, from its {@code *_auth_methods} metadata. The list may hold
   * {@code none}, when authentication is optional.
   *
   * @return the methods
   */
  public @NonNull List<String> getMethods() {
    return this.methods;
  }

  /**
   * Tells whether the endpoint accepts a method.
   *
   * @param method the method, for example {@code private_key_jwt}
   * @return whether it is accepted
   */
  public boolean accepts(final @NonNull String method) {
    return this.methods.contains(Objects.requireNonNull(method, "method must not be null"));
  }

  /**
   * Gets the signing algorithms the entity accepts for {@code private_key_jwt}, from its
   * {@code endpoint_auth_signing_alg_values_supported} metadata.
   *
   * @return the algorithms, empty if the entity lists none
   */
  public @NonNull List<JWSAlgorithm> getSigningAlgorithms() {
    return this.signingAlgorithms;
  }

  /**
   * Gives the endpoint, the entity and the methods.
   */
  @Override
  public @NonNull String toString() {
    return "ClientAuthenticationRequest[%s of %s, %s]".formatted(this.endpoint, this.entityId, this.methods);
  }

}
