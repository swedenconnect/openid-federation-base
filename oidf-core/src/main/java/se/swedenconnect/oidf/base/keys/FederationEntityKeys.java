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
package se.swedenconnect.oidf.base.keys;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationSigningException;

import java.util.List;

/**
 * The Federation Entity Keys of an entity (OpenID Federation 1.0, Section 3.1.1): the keys that sign its Entity
 * Configuration, the Subordinate Statements and trust marks it issues, and its other federation statements.
 * <p>
 * These keys should not be used in other protocols. The keys of an Entity Type, for example the keys an OpenID
 * Provider signs ID tokens with, are published in the metadata of that Entity Type (Section 5.2.1) and are not handled
 * here.
 * </p>
 *
 * @author Martin Lindström
 */
public interface FederationEntityKeys {

  /**
   * Gets the keys to publish in the {@code jwks} claim of the Entity Configuration: the public keys that are in use,
   * and those that will be used later, each with a {@code kid}.
   *
   * @return the public keys
   */
  @NonNull JWKSet getJwkSet();

  /**
   * Gets the keys that are no longer used, for the historical keys endpoint (Section 8.7). Each key has a {@code kid}
   * and an {@code exp}, and a revoked key has its revocation.
   *
   * @return the public historical keys, which may be empty
   */
  @NonNull JWKSet getHistoricalKeys();

  /**
   * Gets the {@code kid} of the key that {@link #sign(JWTClaimsSet, JOSEObjectType)} signs with now. It is used to
   * tell when the signing key has changed, so that statements are signed again.
   *
   * @return the key identifier, or {@code null} if there is no key to sign with
   */
  @Nullable String getSigningKeyId();

  /**
   * Signs claims with the key that is currently used for signing. The JWS header gets the {@code typ}, and the
   * {@code kid} of the key.
   *
   * @param claims the claims
   * @param type the {@code typ} header
   * @return the signed JWT
   * @throws FederationSigningException if there is no key to sign with, or the signing fails
   */
  @NonNull SignedJWT sign(@NonNull JWTClaimsSet claims, @NonNull JOSEObjectType type)
      throws FederationSigningException;

  /**
   * Signs claims with a key that supports one of the preferred algorithms, if there is one, and otherwise as
   * {@link #sign(JWTClaimsSet, JOSEObjectType)} does. It is used where the receiver lists the algorithms it accepts,
   * such as for client authentication at federation endpoints. The default implementation ignores the preferred
   * algorithms.
   *
   * @param claims the claims
   * @param type the {@code typ} header
   * @param preferredAlgorithms the preferred algorithms, which may be empty
   * @return the signed JWT
   * @throws FederationSigningException if there is no key to sign with, or the signing fails
   */
  default @NonNull SignedJWT sign(final @NonNull JWTClaimsSet claims, final @NonNull JOSEObjectType type,
      final @NonNull List<JWSAlgorithm> preferredAlgorithms) throws FederationSigningException {
    return this.sign(claims, type);
  }

}
