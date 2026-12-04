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

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.claims.CommonClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;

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
 * Base class for the statement builders. A builder builds the claims set of a statement, which is signed with a
 * {@link FederationStatementSigner}. The builder holds the clock and the claims that are not defined for the type of
 * statement.
 * <p>
 * Such claims are added with {@link #claim(String, Object)}, or with {@link #criticalClaim(String, Object)} if the
 * recipient must understand them. The {@code crit} claim (OpenID Federation 1.0, Section 13.4) is made from the
 * critical claims when the claims set is built, and is left out when there are none. Claims defined for the type of
 * statement are set with the named methods of the builder, and are rejected by these methods.
 * </p>
 *
 * @param <B> the type of the builder
 * @param <C> the type of the built claims set
 * @author Martin Lindström
 */
public abstract class AbstractStatementBuilder<B extends AbstractStatementBuilder<B, C>, C extends CommonClaimsSet> {

  /** The {@code crit} claim name. */
  protected static final String CRIT_CLAIM_NAME = "crit";

  /** The clock settings. */
  private ClockSettings clockSettings = ClockSettings.defaults();

  /** Claims that are not defined for the type of statement, in the order they were added. */
  private final Map<String, Object> claims = new LinkedHashMap<>();

  /** The names of the critical claims. */
  private final Set<String> criticalClaims = new LinkedHashSet<>();

  /**
   * Constructor.
   */
  protected AbstractStatementBuilder() {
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
   * Builds the claims set of the statement. It is signed with a {@link FederationStatementSigner}.
   *
   * @return the claims set
   * @throws IllegalStateException if the builder lacks required settings, or the settings are inconsistent
   */
  public abstract @NonNull C build();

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
   * Writes the claims set with {@link #claim(String, Object)} and {@link #criticalClaim(String, Object)}, and the
   * {@code crit} claim, to a claims set.
   *
   * @param claimsSet the claims set
   */
  protected void writeClaims(final @NonNull CommonClaimsSet claimsSet) {
    this.claims.forEach(claimsSet::setClaim);
    final List<String> crit = new ArrayList<>(this.getCriticalDefinedClaimNames());
    crit.addAll(this.criticalClaims);
    if (!crit.isEmpty()) {
      claimsSet.setClaim(CRIT_CLAIM_NAME, crit);
    }
  }

  /**
   * Runs the structure check of a claims set.
   *
   * @param check the check
   * @throws IllegalStateException if the claims set is not valid
   */
  protected static void checkStructure(final @NonNull StructureCheck check) {
    try {
      check.check();
    }
    catch (final ParseException e) {
      throw new IllegalStateException("The built claims set is not valid: " + e.getMessage(), e);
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
   * The structure check of a claims set.
   */
  @FunctionalInterface
  protected interface StructureCheck {

    /**
     * Checks the claims set.
     *
     * @throws ParseException if the claims set is not valid
     */
    void check() throws ParseException;
  }

}
