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
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.claims.CommonClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkEntry;

import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Objects;

/**
 * Base class for the signed JWTs of OpenID Federation 1.0. Each subclass holds the claims set of its JWT, from
 * {@code nimbus-oidf-addons}, which is validated when the JWT is parsed. All claims are read from that claims set.
 * <p>
 * When parsed, the {@code typ} header must be the one of the subclass, a {@code kid} header must be present, and all
 * entity identifiers must follow OpenID Federation 1.0, Section 1.2 ({@link EntityIdentifierUtils}). A JWT with the
 * {@code alg} {@code none} is not a signed JWT and is rejected by the Nimbus parser. Parsing does not check the
 * signature or the time claims; that is done by {@link FederationJwtVerifier}.
 * </p>
 *
 * @author Martin Lindström
 */
public abstract class AbstractFederationJwt {

  /** The signed JWT. */
  private final SignedJWT signedJwt;

  /**
   * Parses a claims set.
   *
   * @param <C> the type of the claims set
   */
  @FunctionalInterface
  protected interface ClaimsSetParser<C extends CommonClaimsSet> {

    /**
     * Parses and validates a claims set.
     *
     * @param jwtClaimsSet the claims of the JWT
     * @return the claims set
     * @throws com.nimbusds.oauth2.sdk.ParseException if the claims are not valid
     */
    @NonNull C parse(@NonNull JWTClaimsSet jwtClaimsSet) throws com.nimbusds.oauth2.sdk.ParseException;
  }

  /**
   * Parses content of the JWT, such as a JWT inside it.
   *
   * @param <T> the type of the result
   */
  @FunctionalInterface
  protected interface ContentParser<T> {

    /**
     * Parses the content.
     *
     * @return the result
     * @throws FederationValidationException if the content is not valid
     */
    T parse() throws FederationValidationException;
  }

  /**
   * Constructor. Checks the {@code typ} and {@code kid} headers. The subclass parses the claims with
   * {@link #parseClaimsSet(ClaimsSetParser)}.
   *
   * @param jwt the signed JWT
   * @param type the required {@code typ} header
   * @throws FederationValidationException if the JWT has the wrong headers
   */
  protected AbstractFederationJwt(final @NonNull SignedJWT jwt, final @NonNull JOSEObjectType type)
      throws FederationValidationException {
    this.signedJwt = Objects.requireNonNull(jwt, "jwt must not be null");
    if (!type.equals(this.signedJwt.getHeader().getType())) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWT, "Expected typ %s but was %s"
          .formatted(type, this.signedJwt.getHeader().getType()));
    }
    final String kid = this.signedJwt.getHeader().getKeyID();
    if (kid == null || kid.isEmpty()) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWT, "Missing kid header");
    }
  }

  /**
   * Parses a compact JWT into a signed JWT.
   *
   * @param jwt the compact JWT
   * @return the signed JWT
   * @throws FederationValidationException if the string is not a signed JWT
   */
  protected static @NonNull SignedJWT parseSignedJwt(final @NonNull String jwt) throws FederationValidationException {
    try {
      return SignedJWT.parse(Objects.requireNonNull(jwt, "jwt must not be null"));
    }
    catch (final ParseException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWT, "Not a signed JWT: " + e.getMessage(), e);
    }
  }

  /**
   * Gets the underlying signed JWT.
   *
   * @return the signed JWT
   */
  public @NonNull SignedJWT getSignedJWT() {
    return this.signedJwt;
  }

  /**
   * Gets the JWT in its compact form.
   *
   * @return the compact JWT
   */
  public @NonNull String serialize() {
    return this.signedJwt.serialize();
  }

  /**
   * Gets the {@code kid} header.
   *
   * @return the key identifier of the signing key
   */
  public @NonNull String getKeyId() {
    return this.signedJwt.getHeader().getKeyID();
  }

  /**
   * Gets a copy of the claims of the JWT. Changes to the copy do not affect the JWT.
   *
   * @return the claims set
   */
  public abstract @NonNull CommonClaimsSet getClaimsSet();

  /**
   * Gets the claims set that was parsed with the JWT, for reading claims within the class. It must not be changed.
   *
   * @return the claims set
   */
  protected abstract @NonNull CommonClaimsSet claims();

  /**
   * Gets the {@code iss} claim.
   *
   * @return the issuer
   */
  public @NonNull EntityID getIssuer() {
    return new EntityID(this.claims().getIssuer());
  }

  /**
   * Gets the {@code iat} claim. It is required in all statement types except the signed JWK Set, and the types where it
   * is required override this method to return a non-null value.
   *
   * @return the issue time, or {@code null} if the JWT has none
   */
  public @Nullable Instant getIssueTime() {
    final Date iat = this.claims().getIssueTime();
    return iat == null ? null : iat.toInstant();
  }

  /**
   * Gets the {@code exp} claim.
   *
   * @return the expiration time, or {@code null} if the JWT has none
   */
  public @Nullable Instant getExpirationTime() {
    final Date exp = this.claims().getDateClaim("exp");
    return exp == null ? null : exp.toInstant();
  }

  /**
   * Creates a new claims set from the payload of the JWT, which was validated when the JWT was parsed. Used by
   * {@link #getClaimsSet()}.
   *
   * @param parser parses the claims set
   * @param <C> the type of the claims set
   * @return a new claims set
   * @throws IllegalStateException if the claims are not valid, which cannot happen after a successful parse
   */
  protected <C extends CommonClaimsSet> @NonNull C copyClaimsSet(final @NonNull ClaimsSetParser<C> parser) {
    try {
      return parser.parse(JWTClaimsSet.parse(this.signedJwt.getPayload().toString()));
    }
    catch (final ParseException | com.nimbusds.oauth2.sdk.ParseException e) {
      throw new IllegalStateException("Claims that were validated when parsed are not valid: " + e.getMessage(), e);
    }
  }

  /**
   * Parses the claims set of the JWT, and checks the {@code iss} claim against Section 1.2. Called once by the
   * subclass constructor, which keeps the result.
   *
   * @param parser parses the claims set
   * @param <C> the type of the claims set
   * @return the claims set
   * @throws FederationValidationException if the claims are not valid
   */
  protected <C extends CommonClaimsSet> @NonNull C parseClaimsSet(final @NonNull ClaimsSetParser<C> parser)
      throws FederationValidationException {
    final C claimsSet;
    try {
      claimsSet = parser.parse(this.signedJwt.getJWTClaimsSet());
    }
    catch (final ParseException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWT, "The JWT has no valid claims: " + e.getMessage(),
          e);
    }
    catch (final com.nimbusds.oauth2.sdk.ParseException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWT, "Invalid claims: " + e.getMessage(), e);
    }
    checkEntityId(new EntityID(claimsSet.getIssuer()), "iss");
    return claimsSet;
  }

  /**
   * Parses content that was validated when the JWT was parsed, such as a JWT inside it. Used by getters, so that the
   * content is not kept in two forms.
   *
   * @param parser parses the content
   * @param <T> the type of the result
   * @return the result
   * @throws IllegalStateException if the content is not valid, which cannot happen after a successful parse
   */
  protected static <T> T parseValidated(final @NonNull ContentParser<T> parser) {
    try {
      return parser.parse();
    }
    catch (final FederationValidationException e) {
      throw new IllegalStateException("Content that was validated when parsed is not valid: " + e.getMessage(), e);
    }
  }

  /**
   * Checks an entity identifier against OpenID Federation 1.0, Section 1.2.
   *
   * @param entityId the entity identifier, or {@code null}
   * @param name the name of the claim that holds it, for the error message
   * @throws FederationValidationException if the entity identifier is not valid
   */
  protected static void checkEntityId(final @Nullable EntityID entityId, final @NonNull String name)
      throws FederationValidationException {
    if (entityId == null) {
      return;
    }
    try {
      EntityIdentifierUtils.validate(entityId);
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new FederationValidationException(e.getErrorCode(), "Invalid %s claim: %s".formatted(name, e.getMessage()),
          e);
    }
  }

  /**
   * Checks entity identifiers against OpenID Federation 1.0, Section 1.2.
   *
   * @param entityIds the entity identifiers, or {@code null}
   * @param name the name of the claim that holds them, for the error message
   * @throws FederationValidationException if an entity identifier is not valid
   */
  protected static void checkEntityIds(final @Nullable Collection<EntityID> entityIds, final @NonNull String name)
      throws FederationValidationException {
    if (entityIds != null) {
      for (final EntityID entityId : entityIds) {
        checkEntityId(entityId, name);
      }
    }
  }

  /**
   * Parses the trust marks of a {@code trust_marks} claim.
   *
   * @param entries the trust mark entries, or {@code null}
   * @return the trust marks, or {@code null}
   * @throws FederationValidationException if a trust mark is not valid
   */
  protected static @Nullable List<TrustMarkJwt> parseTrustMarks(final @Nullable List<TrustMarkEntry> entries)
      throws FederationValidationException {
    if (entries == null) {
      return null;
    }
    final List<TrustMarkJwt> trustMarks = new ArrayList<>();
    for (final TrustMarkEntry entry : entries) {
      trustMarks.add(TrustMarkJwt.parse(entry.trustMark().serialize()));
    }
    return Collections.unmodifiableList(trustMarks);
  }

}
