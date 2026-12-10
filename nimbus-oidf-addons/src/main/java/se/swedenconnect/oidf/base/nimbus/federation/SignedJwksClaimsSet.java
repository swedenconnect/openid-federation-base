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
import org.jspecify.annotations.Nullable;

import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The claims of a signed JWK Set (OpenID Federation 1.0, Section 5.2.1): the keys of an Entity Type of an entity,
 * published at its {@code signed_jwks_uri} and signed with one of its Federation Entity Keys. {@code keys},
 * {@code iss} and {@code sub} are required, and {@code iat} and {@code exp} are optional. The Nimbus SDK has no class
 * for it.
 *
 * @author Martin Lindström
 */
public class SignedJwksClaimsSet extends CommonClaimsSet {

  /** The {@code keys} claim name. */
  public static final String KEYS_CLAIM_NAME = "keys";

  /** The {@code exp} claim name. */
  public static final String EXP_CLAIM_NAME = "exp";

  /**
   * Constructor for a new claims set.
   *
   * @param iss the issuer
   * @param sub the entity that owns the keys
   * @param iat the issue time, or {@code null}
   * @param exp the expiration time, or {@code null}
   * @param keys the keys; only their public parts are included
   */
  public SignedJwksClaimsSet(final @NonNull EntityID iss, final @NonNull EntityID sub, final @Nullable Date iat,
      final @Nullable Date exp, final @NonNull JWKSet keys) {
    super();
    this.setClaim(ISS_CLAIM_NAME, Objects.requireNonNull(iss, "iss must not be null").getValue());
    this.setClaim(SUB_CLAIM_NAME, Objects.requireNonNull(sub, "sub must not be null").getValue());
    if (iat != null) {
      this.setDateClaim(IAT_CLAIM_NAME, iat);
    }
    if (exp != null) {
      this.setDateClaim(EXP_CLAIM_NAME, exp);
    }
    this.setClaim(KEYS_CLAIM_NAME, Objects.requireNonNull(keys, "keys must not be null").toJSONObject(true)
        .get(KEYS_CLAIM_NAME));
  }

  /**
   * Constructor parsing and validating the claims of a JWT.
   *
   * @param jwtClaimsSet the claims
   * @throws ParseException if the claims are not valid
   */
  public SignedJwksClaimsSet(final @NonNull JWTClaimsSet jwtClaimsSet) throws ParseException {
    super(JSONObjectUtils.toJSONObject(jwtClaimsSet));
    this.validateRequiredClaimsPresence();
  }

  /**
   * Validates that {@code iss}, {@code sub} and {@code keys} are present and valid, that {@code iat} and {@code exp}
   * are valid times if present, and that no key has private parts.
   *
   * @throws ParseException if a claim is missing or not valid
   */
  public void validateRequiredClaimsPresence() throws ParseException {
    ClaimsValidation.requiredEntityId(this.claims, ISS_CLAIM_NAME);
    ClaimsValidation.requiredEntityId(this.claims, SUB_CLAIM_NAME);
    ClaimsValidation.optionalTime(this.claims, IAT_CLAIM_NAME);
    ClaimsValidation.optionalTime(this.claims, EXP_CLAIM_NAME);
    this.parseKeys();
  }

  /**
   * Gets the {@code sub} claim, the entity that owns the keys.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getSubjectEntityId() {
    return new EntityID(Objects.requireNonNull(this.getStringClaim(SUB_CLAIM_NAME), "sub is validated when parsed"));
  }

  /**
   * Gets the {@code keys} claim, the keys of the Entity Type.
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
   * Parses the {@code keys} claim, an array of public JWKs.
   *
   * @return the keys
   * @throws ParseException if the claim is missing, not an array of valid JWKs, or holds a private key
   */
  private @NonNull JWKSet parseKeys() throws ParseException {
    final Object keys = this.claims.get(KEYS_CLAIM_NAME);
    if (!(keys instanceof List<?>)) {
      throw new ParseException("Missing or invalid %s claim".formatted(KEYS_CLAIM_NAME));
    }
    final JWKSet jwkSet;
    try {
      jwkSet = JWKSet.parse(Map.of(KEYS_CLAIM_NAME, keys));
    }
    catch (final java.text.ParseException e) {
      throw new ParseException("%s is not a valid JWK Set: %s".formatted(KEYS_CLAIM_NAME, e.getMessage()), e);
    }
    for (final JWK key : jwkSet.getKeys()) {
      if (key.isPrivate()) {
        throw new ParseException("%s holds a private key (kid %s)".formatted(KEYS_CLAIM_NAME, key.getKeyID()));
      }
    }
    return jwkSet;
  }

}
