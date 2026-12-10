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

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.claims.CommonClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;

import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The claims of a historical keys response (OpenID Federation 1.0, Section 8.7.2): the keys that an entity no longer
 * uses for signing, with their state.
 * <p>
 * Each key is a JWK with a {@code kid} and an {@code exp}, and may have {@code iat}, {@code nbf} and {@code revoked}.
 * The Nimbus {@link JWK} gives them with {@link JWK#getExpirationTime()}, {@link JWK#getIssueTime()},
 * {@link JWK#getNotBeforeTime()} and {@link JWK#getKeyRevocation()}. The Nimbus SDK has no class for the response.
 * </p>
 *
 * @author Martin Lindström
 */
public class HistoricalKeysClaimsSet extends CommonClaimsSet {

  /** The {@code keys} claim name. */
  public static final String KEYS_CLAIM_NAME = "keys";

  /**
   * Constructor for a new claims set.
   *
   * @param iss the entity whose historical keys these are
   * @param iat the issue time
   * @param keys the historical keys, each with a {@code kid} and an expiration time
   * @throws IllegalArgumentException if a key has no {@code kid} or no expiration time
   */
  public HistoricalKeysClaimsSet(final @NonNull EntityID iss, final @NonNull Date iat, final @NonNull JWKSet keys) {
    super();
    this.setClaim(ISS_CLAIM_NAME, Objects.requireNonNull(iss, "iss must not be null").getValue());
    this.setDateClaim(IAT_CLAIM_NAME, Objects.requireNonNull(iat, "iat must not be null"));
    this.setClaim(KEYS_CLAIM_NAME, Objects.requireNonNull(keys, "keys must not be null").toJSONObject(true)
        .get(KEYS_CLAIM_NAME));
    try {
      this.validateRequiredClaimsPresence();
    }
    catch (final ParseException e) {
      throw new IllegalArgumentException(e.getMessage(), e);
    }
  }

  /**
   * Constructor parsing and validating the claims of a JWT.
   *
   * @param jwtClaimsSet the claims
   * @throws ParseException if the claims are not valid
   */
  public HistoricalKeysClaimsSet(final @NonNull JWTClaimsSet jwtClaimsSet) throws ParseException {
    super(JSONObjectUtils.toJSONObject(jwtClaimsSet));
    this.validateRequiredClaimsPresence();
  }

  /**
   * Validates that {@code iss}, {@code iat} and {@code keys} are present and valid, and that every key has a unique
   * {@code kid} and an {@code exp}.
   *
   * @throws ParseException if a claim is missing or not valid
   */
  public void validateRequiredClaimsPresence() throws ParseException {
    ClaimsValidation.requiredEntityId(this.claims, ISS_CLAIM_NAME);
    ClaimsValidation.requiredTime(this.claims, IAT_CLAIM_NAME);
    for (final JWK key : this.parseKeys().getKeys()) {
      if (key.getExpirationTime() == null) {
        throw new ParseException("Key %s in %s has no exp".formatted(key.getKeyID(), KEYS_CLAIM_NAME));
      }
    }
  }

  /**
   * Gets the {@code keys} claim, the historical keys with their state.
   *
   * @return the keys
   */
  public @NonNull JWKSet getKeys() {
    try {
      return this.parseKeys();
    }
    catch (final ParseException e) {
      throw ClaimsValidation.invalidClaim(e);
    }
  }

  /**
   * Parses the {@code keys} claim, an array of JWKs, each with a unique {@code kid}.
   *
   * @return the keys
   * @throws ParseException if the claim is missing or not an array of valid JWKs
   */
  private @NonNull JWKSet parseKeys() throws ParseException {
    final Object keys = this.claims.get(KEYS_CLAIM_NAME);
    if (!(keys instanceof List<?>)) {
      throw new ParseException("Missing or invalid %s claim".formatted(KEYS_CLAIM_NAME));
    }
    return ClaimsValidation.toJwkSet(Map.of(KEYS_CLAIM_NAME, keys), KEYS_CLAIM_NAME);
  }

}
