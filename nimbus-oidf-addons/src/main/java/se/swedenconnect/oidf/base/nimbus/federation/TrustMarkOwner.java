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
package se.swedenconnect.oidf.base.nimbus.federation;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The owner of a trust mark type, from the {@code trust_mark_owners} claim of a Trust Anchor's Entity Configuration
 * (OpenID Federation 1.0, Section 3.1.2).
 *
 * @param subject the entity identifier of the owner
 * @param jwks the owner's Federation Entity Keys
 * @author Martin Lindström
 */
public record TrustMarkOwner(@NonNull EntityID subject, @NonNull JWKSet jwks) {

  /**
   * Constructor.
   *
   * @param subject the entity identifier of the owner
   * @param jwks the owner's Federation Entity Keys
   */
  public TrustMarkOwner {
    Objects.requireNonNull(subject, "subject must not be null");
    Objects.requireNonNull(jwks, "jwks must not be null");
  }

  /**
   * Parses an owner, a JSON object with {@code sub} and {@code jwks}.
   *
   * @param owner the owner
   * @return the owner
   * @throws ParseException if the owner is not valid
   */
  public static @NonNull TrustMarkOwner parse(final @NonNull Map<String, Object> owner) throws ParseException {
    final JWKSet jwks = ClaimsValidation.optionalJwkSet(owner, "jwks");
    if (jwks == null) {
      throw new ParseException("Missing jwks of trust mark owner");
    }
    return new TrustMarkOwner(ClaimsValidation.requiredEntityId(owner, "sub"), jwks);
  }

  /**
   * Gives the owner as JSON. Only public keys are included.
   *
   * @return the owner
   */
  public @NonNull Map<String, Object> toMap() {
    final Map<String, Object> map = new LinkedHashMap<>();
    map.put("sub", this.subject.getValue());
    map.put("jwks", this.jwks.toPublicJWKSet().toJSONObject(true));
    return map;
  }

}
