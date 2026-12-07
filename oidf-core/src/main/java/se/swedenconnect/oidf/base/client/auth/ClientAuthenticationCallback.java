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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationSigningException;

import java.util.Optional;

/**
 * Called by the federation client when an endpoint accepts or requires client authentication (OpenID Federation 1.0,
 * Section 8.8), that is, when its {@code *_auth_methods} metadata lists methods other than {@code none}. The callback
 * gives the authentication to send, or declines. If it declines, a request to an endpoint where authentication is
 * optional is sent without it, and a request to an endpoint that requires it fails without being sent.
 * <p>
 * The callback is called for every authenticated request, so that, for example, a {@code private_key_jwt} assertion is
 * made new each time. {@link PrivateKeyJwtAuthentication} is a callback for {@code private_key_jwt}, and its
 * {@link PrivateKeyJwtAuthentication#create(ClientAuthenticationRequest)} can be used by a callback of the
 * application's own that handles several methods.
 * </p>
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface ClientAuthenticationCallback {

  /**
   * Gives the authentication for a request to an endpoint.
   *
   * @param request the endpoint and what it accepts
   * @return the authentication, or empty if the callback cannot authenticate to the endpoint
   * @throws FederationSigningException if the authentication cannot be made, for example because signing fails
   */
  @NonNull Optional<ClientAuthentication> authenticate(final @NonNull ClientAuthenticationRequest request)
      throws FederationSigningException;

  /**
   * Gets the entity that the callback authenticates as. The federation client caches the responses from endpoints
   * that accept authentication per entity, so that clients that authenticate as different entities can share a cache
   * store. The default is {@code null}: the responses are cached as for a client without authentication.
   *
   * @return the entity identifier, or {@code null} if it is not known
   */
  default @Nullable EntityID getEntityId() {
    return null;
  }

  /**
   * Gives a callback that never authenticates, the default of the federation client.
   *
   * @return the callback
   */
  static @NonNull ClientAuthenticationCallback none() {
    return request -> Optional.empty();
  }

}
