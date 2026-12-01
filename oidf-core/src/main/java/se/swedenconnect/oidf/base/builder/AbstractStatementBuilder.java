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
package se.swedenconnect.oidf.base.builder;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.claims.CommonClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.model.AbstractFederationJwt;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Base class for the statement builders. It holds the keys that sign the statement, the clock, and the claims that
 * are not defined for the type of statement.
 * <p>
 * Such claims are added with {@link #claim(String, Object)}, or with {@link #criticalClaim(String, Object)} if the
 * recipient must understand them. The {@code crit} claim (OpenID Federation 1.0, Section 13.4) is made from the
 * critical claims when the statement is built, and is left out when there are none. Claims defined for the type of
 * statement are set with the named methods of the builder, and are rejected by these methods.
 * </p>
 *
 * @param <B> the type of the builder
 * @param <T> the type of the built statement
 * @author Martin Lindström
 */
public abstract class AbstractStatementBuilder<B extends AbstractStatementBuilder<B, T>,
    T extends AbstractFederationJwt> {

  /** The {@code crit} claim name. */
  protected static final String CRIT_CLAIM_NAME = "crit";

  /** The keys that sign the statement. */
  private final FederationEntityKeys keys;

  /** The clock settings. */
  private ClockSettings clockSettings = ClockSettings.defaults();

  /** Claims that are not defined for the type of statement, in the order they were added. */
  private final Map<String, Object> claims = new LinkedHashMap<>();

  /** The names of the critical claims. */
  private final Set<String> criticalClaims = new LinkedHashSet<>();

  /**
   * Constructor.
   *
   * @param keys the keys that sign the statement
   */
  protected AbstractStatementBuilder(final @NonNull FederationEntityKeys keys) {
    this.keys = Objects.requireNonNull(keys, "keys must not be null");
  }

  /**
   * Gives this builder.
   *
   * @return this builder
   */
  protected abstract @NonNull B self();

  /**
   * Gets the names of the claims defined for the type of statement, which are set with the named methods.
   *
   * @return the claim names
   */
  protected abstract @NonNull Set<String> getDefinedClaimNames();

  /**
   * Gets the names of claims that must not be included in the type of statement. They are rejected by
   * {@link #claim(String, Object)} and {@link #criticalClaim(String, Object)}. The default is none.
   *
   * @return the claim names
   */
  protected @NonNull Set<String> getForbiddenClaimNames() {
    return Set.of();
  }

  /**
   * Gets the names of claims set with the named methods of the builder that are to be listed in {@code crit}. The
   * default is none.
   *
   * @return the claim names
   */
  protected @NonNull Set<String> getCriticalDefinedClaimNames() {
    return Set.of();
  }

  /**
   * Builds and signs the statement.
   *
   * @return the statement
   * @throws IllegalStateException if the builder lacks required settings, or the settings are inconsistent
   * @throws FederationSigningException if the statement cannot be signed
   */
  public abstract @NonNull T build() throws FederationSigningException;

  /**
   * Sets the clock settings. The clock gives the issue time; the clock skew is not used. Default is
   * {@link ClockSettings#defaults()}.
   *
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return this builder
   */
  public @NonNull B clockSettings(final @Nullable ClockSettings clockSettings) {
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    return this.self();
  }

  /**
   * Sets a claim that is not defined for the type of statement.
   *
   * @param name the claim name
   * @param value the value, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the claim is defined for the type of statement
   */
  public @NonNull B claim(final @NonNull String name, final @Nullable Object value) {
    this.checkClaimName(name);
    this.criticalClaims.remove(name);
    if (value == null) {
      this.claims.remove(name);
    }
    else {
      this.claims.put(name, value);
    }
    return this.self();
  }

  /**
   * Sets a claim that is not defined for the type of statement, and that the recipient must understand. The claim is
   * listed in {@code crit}.
   *
   * @param name the claim name
   * @param value the value
   * @return this builder
   * @throws IllegalArgumentException if the claim is defined for the type of statement
   */
  public @NonNull B criticalClaim(final @NonNull String name, final @NonNull Object value) {
    this.checkClaimName(name);
    this.claims.put(name, Objects.requireNonNull(value, "value must not be null"));
    this.criticalClaims.add(name);
    return this.self();
  }

  /**
   * Gets the current time from the clock, in whole seconds, the precision of the time claims. Used as the issue time.
   *
   * @return the current time
   */
  protected @NonNull Instant now() {
    return this.clockSettings.now().truncatedTo(ChronoUnit.SECONDS);
  }

  /**
   * Adds the claims set with {@link #claim(String, Object)} and {@link #criticalClaim(String, Object)}, and the
   * {@code crit} claim, to the claims of the statement, and signs them.
   *
   * @param claims the claims defined for the type of statement
   * @param type the {@code typ} header
   * @return the signed JWT
   * @throws FederationSigningException if the statement cannot be signed
   */
  protected @NonNull SignedJWT sign(final @NonNull JWTClaimsSet claims, final @NonNull JOSEObjectType type)
      throws FederationSigningException {
    final JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder(claims);
    this.claims.forEach(builder::claim);
    final List<String> crit = new ArrayList<>(this.getCriticalDefinedClaimNames());
    crit.addAll(this.criticalClaims);
    if (!crit.isEmpty()) {
      builder.claim(CRIT_CLAIM_NAME, crit);
    }
    return this.keys.sign(builder.build(), type);
  }

  /**
   * Gets the keys that sign the statement.
   *
   * @return the keys
   */
  protected @NonNull FederationEntityKeys getKeys() {
    return this.keys;
  }

  /**
   * Creates the statement from the signed JWT, using the parsing of the statement type.
   *
   * @param parser parses the signed JWT
   * @param jwt the signed JWT
   * @param <S> the type of the statement
   * @return the statement
   * @throws IllegalStateException if the statement is not valid, which means that the builder has a bug
   */
  protected static <S extends AbstractFederationJwt> @NonNull S toStatement(
      final @NonNull StatementParser<S> parser, final @NonNull SignedJWT jwt) {
    try {
      return parser.parse(jwt);
    }
    catch (final FederationValidationException e) {
      throw new IllegalStateException("The built statement is not valid: " + e.getMessage(), e);
    }
  }

  /**
   * Gives the claims of a claims set as a JWT claims set.
   *
   * @param claimsSet the claims set
   * @return the JWT claims set
   * @throws IllegalStateException if the claims cannot be converted, which means that the builder has a bug
   */
  protected static @NonNull JWTClaimsSet toJwtClaimsSet(final @NonNull CommonClaimsSet claimsSet) {
    try {
      return claimsSet.toJWTClaimsSet();
    }
    catch (final ParseException e) {
      throw new IllegalStateException("Invalid claims: " + e.getMessage(), e);
    }
  }

  /**
   * Checks an entity identifier against OpenID Federation 1.0, Section 1.2.
   *
   * @param entityId the entity identifier
   * @param name the name of the setting, for the error message
   * @return the entity identifier
   * @throws IllegalArgumentException if the entity identifier is not valid
   */
  protected static @NonNull EntityID checkEntityId(final @NonNull EntityID entityId, final @NonNull String name) {
    try {
      EntityIdentifierUtils.validate(Objects.requireNonNull(entityId, name + " must not be null"));
      return entityId;
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new IllegalArgumentException("Invalid %s: %s".formatted(name, e.getMessage()), e);
    }
  }

  /**
   * Checks that a claim name is not defined for the type of statement.
   *
   * @param name the claim name
   * @throws IllegalArgumentException if the claim is defined for the type of statement
   */
  private void checkClaimName(final @NonNull String name) {
    Objects.requireNonNull(name, "name must not be null");
    if (CRIT_CLAIM_NAME.equals(name) || this.getDefinedClaimNames().contains(name)) {
      throw new IllegalArgumentException("The claim %s is set with the named methods of the builder".formatted(name));
    }
    if (this.getForbiddenClaimNames().contains(name)) {
      throw new IllegalArgumentException("The claim %s must not be included in this statement".formatted(name));
    }
  }

  /**
   * Parses a signed JWT into a statement.
   *
   * @param <S> the type of the statement
   */
  @FunctionalInterface
  protected interface StatementParser<S extends AbstractFederationJwt> {

    /**
     * Parses the signed JWT.
     *
     * @param jwt the signed JWT
     * @return the statement
     * @throws FederationValidationException if the JWT is not a valid statement
     */
    @NonNull S parse(@NonNull SignedJWT jwt) throws FederationValidationException;
  }

}
