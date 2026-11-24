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
package se.swedenconnect.oidf.base.model;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Creates signed JWTs for the tests.
 *
 * @author Martin Lindström
 */
public final class TestJwts {

  public static final Instant NOW = Instant.parse("2026-11-19T12:00:00Z");

  public static final String TA = "https://ta.example.com";
  public static final String IM = "https://im.example.com";
  public static final String LEAF = "https://rp.example.com";
  public static final String TMI = "https://tmi.example.com";
  public static final String OWNER = "https://owner.example.com";
  public static final String TM_TYPE = "https://ta.example.com/tm/certified";

  private TestJwts() {
  }

  public static ECKey key(final String kid) {
    try {
      return new ECKeyGenerator(Curve.P_256).keyID(kid).generate();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  public static Map<String, Object> jwks(final ECKey key) {
    return new JWKSet(key.toPublicJWK()).toJSONObject();
  }

  /**
   * Gives claims with iss, sub, iat and exp, issued now and valid for one hour.
   */
  public static Map<String, Object> claims(final String iss, final String sub) {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", iss);
    claims.put("sub", sub);
    claims.put("iat", NOW.getEpochSecond());
    claims.put("exp", NOW.plusSeconds(3600).getEpochSecond());
    return claims;
  }

  /**
   * Gives the claims of an Entity Configuration with its own key.
   */
  public static Map<String, Object> entityConfiguration(final String entityId, final ECKey key) {
    final Map<String, Object> claims = claims(entityId, entityId);
    claims.put("jwks", jwks(key));
    return claims;
  }

  /**
   * Gives the claims of a historical keys response with one key that expired an hour ago.
   */
  public static Map<String, Object> historicalKeys(final String iss) {
    final Map<String, Object> oldKey = new LinkedHashMap<>(key("old-1").toPublicJWK().toJSONObject());
    oldKey.put("iat", NOW.minusSeconds(86400).getEpochSecond());
    oldKey.put("exp", NOW.minusSeconds(3600).getEpochSecond());
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", iss);
    claims.put("iat", NOW.getEpochSecond());
    claims.put("keys", List.of(oldKey));
    return claims;
  }

  public static String sign(final String type, final ECKey key, final Map<String, Object> claims) {
    return sign(type == null ? null : new JOSEObjectType(type), key.getKeyID(), key, claims, null);
  }

  public static String sign(final JOSEObjectType type, final String kid, final ECKey key,
      final Map<String, Object> claims,
      final List<String> trustChainHeader) {
    try {
      final JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.ES256).type(type).keyID(kid);
      if (trustChainHeader != null) {
        header.customParam("trust_chain", trustChainHeader);
      }
      final JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder();
      claims.forEach((name, value) -> claimsBuilder.claim(name,
          ("iat".equals(name) || "exp".equals(name)) && value instanceof final Long seconds
              ? Date.from(Instant.ofEpochSecond(seconds))
              : value));
      final SignedJWT jwt = new SignedJWT(header.build(), claimsBuilder.build());
      jwt.sign(new ECDSASigner(key));
      return jwt.serialize();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

}
