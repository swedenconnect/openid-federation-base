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
package se.swedenconnect.oidf.base.trust.trustmark;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * A {@link TrustMarkStatusPolicy} based on the lifetime of a trust mark: the time between its {@code iat} and its
 * {@code exp}. The status of a trust mark that lives shorter than a limit is not checked, since it soon expires
 * anyway. The status of a trust mark that lives as long as the limit or longer, or that has no {@code exp}, may be at
 * most a given age.
 * <p>
 * By default, the limit is {@value #DEFAULT_LIFETIME_LIMIT_DAYS} days and the age one day. This is the policy given by
 * {@link TrustMarkStatusPolicy#defaultPolicy()}.
 * </p>
 *
 * @author Martin Lindström
 */
public final class LifetimeTrustMarkStatusPolicy implements TrustMarkStatusPolicy {

  /** The default lifetime limit in days. */
  public static final int DEFAULT_LIFETIME_LIMIT_DAYS = 7;

  /** The default lifetime limit: trust marks that live shorter are not checked. */
  public static final Duration DEFAULT_LIFETIME_LIMIT = Duration.ofDays(DEFAULT_LIFETIME_LIMIT_DAYS);

  /** The default longest age of a status of a trust mark that is checked. */
  public static final Duration DEFAULT_MAX_STATUS_AGE = Duration.ofDays(1);

  /** Trust marks that live shorter than this are not checked. */
  private final Duration lifetimeLimit;

  /** The longest age of a status of a trust mark that is checked. */
  private final Duration maxStatusAge;

  /**
   * Constructor.
   *
   * @param lifetimeLimit trust marks that live shorter than this are not checked, or {@code null} for
   *     {@link #DEFAULT_LIFETIME_LIMIT}
   * @param maxStatusAge the longest age of a status of a trust mark that is checked, {@link Duration#ZERO} to ask the
   *     issuer every time, or {@code null} for {@link #DEFAULT_MAX_STATUS_AGE}
   * @throws IllegalArgumentException if a duration is negative
   */
  public LifetimeTrustMarkStatusPolicy(final @Nullable Duration lifetimeLimit, final @Nullable Duration maxStatusAge) {
    this.lifetimeLimit = lifetimeLimit != null ? lifetimeLimit : DEFAULT_LIFETIME_LIMIT;
    this.maxStatusAge = maxStatusAge != null ? maxStatusAge : DEFAULT_MAX_STATUS_AGE;
    if (this.lifetimeLimit.isNegative() || this.maxStatusAge.isNegative()) {
      throw new IllegalArgumentException("The durations must not be negative");
    }
  }

  /**
   * Gives no age for a trust mark that lives shorter than the limit, and the configured age for one that lives as long
   * as the limit or longer, or has no {@code exp}.
   */
  @Override
  public @Nullable Duration getMaxStatusAge(final @NonNull TrustMarkJwt trustMark) {
    final Instant expirationTime = Objects.requireNonNull(trustMark, "trustMark must not be null").getExpirationTime();
    if (expirationTime == null) {
      return this.maxStatusAge;
    }
    final Duration lifetime = Duration.between(trustMark.getIssueTime(), expirationTime);
    return lifetime.compareTo(this.lifetimeLimit) < 0 ? null : this.maxStatusAge;
  }

}
