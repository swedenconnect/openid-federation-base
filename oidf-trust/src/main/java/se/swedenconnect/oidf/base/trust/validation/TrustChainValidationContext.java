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
package se.swedenconnect.oidf.base.trust.validation;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TrustedEntity;

import java.util.Objects;
import java.util.Set;

/**
 * What a {@link TrustChainValidationStep} gets besides the chain. It is set up by {@link TrustChainValidator} for each
 * validation and handed to the steps; it is not created by callers.
 *
 * @author Martin Lindström
 */
public final class TrustChainValidationContext {

  /** The context the chain is validated in. */
  private final EntityTrust entityTrust;

  /** The trusted entity the chain ends at. */
  private final TrustedEntity trustedEntity;

  /** The clock and clock skew. */
  private final ClockSettings clockSettings;

  /** The claim names that may be listed in {@code crit}. */
  private final Set<String> understoodClaims;

  /**
   * Constructor.
   *
   * @param entityTrust the context the chain is validated in
   * @param trustedEntity the trusted entity the chain ends at
   * @param understoodClaims the claim names that may be listed in {@code crit}
   * @param clockSettings the clock and clock skew of the validator, or {@code null} for
   *     {@link ClockSettings#defaults()}
   */
  TrustChainValidationContext(final @NonNull EntityTrust entityTrust, final @NonNull TrustedEntity trustedEntity,
      final @NonNull Set<String> understoodClaims, final @Nullable ClockSettings clockSettings) {
    this.entityTrust = Objects.requireNonNull(entityTrust, "entityTrust must not be null");
    this.trustedEntity = Objects.requireNonNull(trustedEntity, "trustedEntity must not be null");
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    this.understoodClaims = Set.copyOf(Objects.requireNonNull(understoodClaims, "understoodClaims must not be null"));
  }

  /**
   * Gets the context the chain is validated in.
   *
   * @return the entity trust given to the validator
   */
  public @NonNull EntityTrust getEntityTrust() {
    return this.entityTrust;
  }

  /**
   * Gets the trusted entity the chain ends at, with its configured keys.
   *
   * @return the trusted entity
   */
  public @NonNull TrustedEntity getTrustedEntity() {
    return this.trustedEntity;
  }

  /**
   * Gets the clock and clock skew for time checks.
   *
   * @return the clock settings of the validator
   */
  public @NonNull ClockSettings getClockSettings() {
    return this.clockSettings;
  }

  /**
   * Gets the claim names that may be listed in {@code crit} (OpenID Federation 1.0, Section 13.4). The validator
   * collects them: the extension claims that the library processes ({@code ec_location}), and those that the steps of
   * the validator declare in {@link TrustChainValidationStep#understoodClaims()}.
   *
   * @return the understood claim names, never empty
   */
  public @NonNull Set<String> getUnderstoodClaims() {
    return this.understoodClaims;
  }

}
