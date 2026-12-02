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
package se.swedenconnect.oidf.base.client;

import com.nimbusds.jose.jwk.JWKSet;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;

import java.net.URI;

/**
 * Fetches the JWK Set of an Entity Type, published at a {@code jwks_uri} or a {@code signed_jwks_uri} in the metadata
 * of that Entity Type (OpenID Federation 1.0, Section 5.2.1). The federation clients of the library implement it, so
 * that the keys are fetched and cached the same way as federation data.
 * <p>
 * A fetched JWK Set is not verified; a signed JWK Set is verified with
 * {@link se.swedenconnect.oidf.base.FederationJwtVerifier#verifySignedJwks(SignedJwksJwt,
 * com.nimbusds.openid.connect.sdk.federation.entities.EntityID, JWKSet)}.
 * </p>
 *
 * @author Martin Lindström
 */
public interface JwksFetcher {

  /**
   * Fetches the JWK Set at a {@code jwks_uri}.
   *
   * @param jwksUri the URL
   * @param cacheMode the cache mode of the call, or {@code null} for the default of the fetcher, for example
   *     {@link CacheMode#REFRESH} to get the keys again after a token with an unknown {@code kid}
   * @return the JWK Set, with public keys only
   * @throws FederationFetchException if the JWK Set cannot be fetched, or the response is not a JWK Set of public keys
   */
  @NonNull JWKSet jwks(final @NonNull URI jwksUri, final @Nullable CacheMode cacheMode)
      throws FederationFetchException;

  /**
   * Fetches the JWK Set at a {@code jwks_uri}, with the default cache mode.
   *
   * @param jwksUri the URL
   * @return the JWK Set, with public keys only
   * @throws FederationFetchException if the JWK Set cannot be fetched, or the response is not a JWK Set of public keys
   */
  default @NonNull JWKSet jwks(final @NonNull URI jwksUri) throws FederationFetchException {
    return this.jwks(jwksUri, null);
  }

  /**
   * Fetches the signed JWK Set at a {@code signed_jwks_uri}.
   *
   * @param signedJwksUri the URL
   * @param cacheMode the cache mode of the call, or {@code null} for the default of the fetcher
   * @return the signed JWK Set, not verified
   * @throws FederationFetchException if the signed JWK Set cannot be fetched, or the response is not one
   */
  @NonNull SignedJwksJwt signedJwks(final @NonNull URI signedJwksUri, final @Nullable CacheMode cacheMode)
      throws FederationFetchException;

  /**
   * Fetches the signed JWK Set at a {@code signed_jwks_uri}, with the default cache mode.
   *
   * @param signedJwksUri the URL
   * @return the signed JWK Set, not verified
   * @throws FederationFetchException if the signed JWK Set cannot be fetched, or the response is not one
   */
  default @NonNull SignedJwksJwt signedJwks(final @NonNull URI signedJwksUri) throws FederationFetchException {
    return this.signedJwks(signedJwksUri, null);
  }

}
