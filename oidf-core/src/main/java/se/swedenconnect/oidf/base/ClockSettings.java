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
package se.swedenconnect.oidf.base;

import org.jspecify.annotations.NonNull;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * The clock and the allowed clock skew, shared by all time checks.
 *
 * @param clock the clock used for all time checks
 * @param clockSkew the allowed clock skew, used by all time checks
 * @author Martin Lindström
 */
public record ClockSettings(@NonNull Clock clock, @NonNull Duration clockSkew) {

  /** The default clock skew, 15 seconds. */
  public static final Duration DEFAULT_CLOCK_SKEW = Duration.ofSeconds(15);

  /**
   * Constructor.
   *
   * @param clock the clock used for all time checks
   * @param clockSkew the allowed clock skew, used by all time checks
   * @throws IllegalArgumentException if the clock skew is negative
   */
  public ClockSettings {
    Objects.requireNonNull(clock, "clock must not be null");
    Objects.requireNonNull(clockSkew, "clockSkew must not be null");
    if (clockSkew.isNegative()) {
      throw new IllegalArgumentException("clockSkew must not be negative");
    }
  }

  /**
   * Gives the default settings: the system clock in UTC and a clock skew of 15 seconds.
   *
   * @return the default settings
   */
  public static @NonNull ClockSettings defaults() {
    return new ClockSettings(Clock.systemUTC(), DEFAULT_CLOCK_SKEW);
  }

  /**
   * Gives a copy of these settings with another clock.
   *
   * @param clock the clock
   * @return the new settings
   */
  public @NonNull ClockSettings withClock(final @NonNull Clock clock) {
    return new ClockSettings(clock, this.clockSkew);
  }

  /**
   * Gives a copy of these settings with another clock skew.
   *
   * @param clockSkew the allowed clock skew
   * @return the new settings
   */
  public @NonNull ClockSettings withClockSkew(final @NonNull Duration clockSkew) {
    return new ClockSettings(this.clock, clockSkew);
  }

  /**
   * Gives the current time according to the clock.
   *
   * @return the current time
   */
  public @NonNull Instant now() {
    return this.clock.instant();
  }

  /**
   * Tells whether an expiration time has passed, allowing for the clock skew.
   *
   * @param expirationTime the expiration time, for example the {@code exp} claim
   * @return {@code true} if the current time is after the expiration time plus the clock skew
   */
  public boolean isExpired(final @NonNull Instant expirationTime) {
    return this.now().isAfter(expirationTime.plus(this.clockSkew));
  }

  /**
   * Tells whether a time is in the future, allowing for the clock skew. Used to reject statements issued in the
   * future.
   *
   * @param time the time, for example the {@code iat} claim
   * @return {@code true} if the time minus the clock skew is after the current time
   */
  public boolean isInFuture(final @NonNull Instant time) {
    return time.minus(this.clockSkew).isAfter(this.now());
  }

}
