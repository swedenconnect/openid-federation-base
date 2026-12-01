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
package se.swedenconnect.oidf.base.trust.registry;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.time.Duration;

/**
 * How the {@link FederationPeerSource} keeps its peers.
 *
 * @author Martin Lindström
 */
public final class FederationPeerSettings {

  /** The default time a peer may be used after it has expired: none. */
  public static final Duration DEFAULT_EXPIRY_THRESHOLD = Duration.ZERO;

  /** The default time before an expired peer is resolved again on read after a failed attempt: 30 seconds. */
  public static final Duration DEFAULT_RETRY_DELAY = Duration.ofSeconds(30);

  /** The default time a not-found record is kept: 5 minutes. */
  public static final Duration DEFAULT_NOT_FOUND_TIME = Duration.ofMinutes(5);

  /** The default time a trust mark type the issuer did not have is not asked for again: 1 hour. */
  public static final Duration DEFAULT_MISSING_TRUST_MARK_TIME = Duration.ofHours(1);

  /** How long a peer may be used after it has expired. */
  private final Duration expiryThreshold;

  /** How long after a failed attempt an expired peer is not resolved again on read. */
  private final Duration retryDelay;

  /** How long a not-found record is kept. */
  private final Duration notFoundTime;

  /** How long a trust mark type the issuer did not have is not asked for again. */
  private final Duration missingTrustMarkTime;

  /** Whether a held peer that the federation no longer knows is kept until it expires. */
  private final boolean keepUntilExpiry;

  /** Whether a peer that is not held is resolved when it is looked up. */
  private final boolean resolveOnMiss;

  /**
   * Constructor.
   *
   * @param expiryThreshold how long a peer may be used after it has expired, when it cannot be renewed, or
   *     {@code null} for {@link #DEFAULT_EXPIRY_THRESHOLD}
   * @param retryDelay how long after a failed attempt an expired peer is not resolved again when it is read, or
   *     {@code null} for {@link #DEFAULT_RETRY_DELAY}
   * @param notFoundTime how long a not-found record is kept, or {@code null} for {@link #DEFAULT_NOT_FOUND_TIME}
   * @param missingTrustMarkTime how long a trust mark type that the issuer did not have is not asked for again, or
   *     {@code null} for {@link #DEFAULT_MISSING_TRUST_MARK_TIME}
   * @param keepUntilExpiry whether a held peer that the federation no longer knows is kept until it expires, or
   *     {@code null} for {@code true}
   * @param resolveOnMiss whether a peer that is not held is resolved when it is looked up, or {@code null} for
   *     {@code true}
   * @throws IllegalArgumentException if a duration is negative
   */
  public FederationPeerSettings(final @Nullable Duration expiryThreshold, final @Nullable Duration retryDelay,
      final @Nullable Duration notFoundTime, final @Nullable Duration missingTrustMarkTime,
      final @Nullable Boolean keepUntilExpiry, final @Nullable Boolean resolveOnMiss) {
    this.expiryThreshold = nonNegative(expiryThreshold, DEFAULT_EXPIRY_THRESHOLD, "expiryThreshold");
    this.retryDelay = nonNegative(retryDelay, DEFAULT_RETRY_DELAY, "retryDelay");
    this.notFoundTime = nonNegative(notFoundTime, DEFAULT_NOT_FOUND_TIME, "notFoundTime");
    this.missingTrustMarkTime = nonNegative(missingTrustMarkTime, DEFAULT_MISSING_TRUST_MARK_TIME,
        "missingTrustMarkTime");
    this.keepUntilExpiry = keepUntilExpiry == null || keepUntilExpiry;
    this.resolveOnMiss = resolveOnMiss == null || resolveOnMiss;
  }

  /**
   * Gives the default settings.
   *
   * @return the settings
   */
  public static @NonNull FederationPeerSettings defaults() {
    return new FederationPeerSettings(null, null, null, null, null, null);
  }

  /**
   * Creates a builder.
   *
   * @return the builder
   */
  public static @NonNull Builder builder() {
    return new Builder();
  }

  /**
   * Gets how long a peer may be used after it has expired, when it cannot be renewed.
   *
   * @return the threshold
   */
  public @NonNull Duration getExpiryThreshold() {
    return this.expiryThreshold;
  }

  /**
   * Gets how long after a failed attempt an expired peer is not resolved again when it is read.
   *
   * @return the retry delay
   */
  public @NonNull Duration getRetryDelay() {
    return this.retryDelay;
  }

  /**
   * Gets how long a not-found record is kept.
   *
   * @return the time
   */
  public @NonNull Duration getNotFoundTime() {
    return this.notFoundTime;
  }

  /**
   * Gets how long a trust mark type that the issuer did not have is not asked for again.
   *
   * @return the time
   */
  public @NonNull Duration getMissingTrustMarkTime() {
    return this.missingTrustMarkTime;
  }

  /**
   * Tells whether a held peer that the federation no longer knows is kept until it expires, marked as retained.
   *
   * @return whether the peer is kept
   */
  public boolean isKeepUntilExpiry() {
    return this.keepUntilExpiry;
  }

  /**
   * Tells whether a peer that is not held is resolved when it is looked up. When it is not, only peers that discovery
   * or an explicit resolution has added are held.
   *
   * @return whether a peer is resolved on a miss
   */
  public boolean isResolveOnMiss() {
    return this.resolveOnMiss;
  }

  /**
   * Checks that a duration is not negative.
   *
   * @param value the value, or {@code null}
   * @param defaultValue the default value
   * @param name the name, for the message
   * @return the value, or the default
   */
  private static @NonNull Duration nonNegative(final @Nullable Duration value, final @NonNull Duration defaultValue,
      final @NonNull String name) {
    if (value != null && value.isNegative()) {
      throw new IllegalArgumentException(name + " must not be negative");
    }
    return value != null ? value : defaultValue;
  }

  /**
   * Builder for {@link FederationPeerSettings}.
   */
  public static final class Builder {

    /** The expiry threshold. */
    private @Nullable Duration expiryThreshold;

    /** The retry delay. */
    private @Nullable Duration retryDelay;

    /** The not-found time. */
    private @Nullable Duration notFoundTime;

    /** The missing trust mark time. */
    private @Nullable Duration missingTrustMarkTime;

    /** Whether to keep until expiry. */
    private @Nullable Boolean keepUntilExpiry;

    /** Whether to resolve on a miss. */
    private @Nullable Boolean resolveOnMiss;

    /**
     * Use the builder method.
     */
    private Builder() {
    }

    /**
     * Sets how long a peer may be used after it has expired, when it cannot be renewed.
     *
     * @param expiryThreshold the threshold
     * @return this builder
     */
    public @NonNull Builder expiryThreshold(final @NonNull Duration expiryThreshold) {
      this.expiryThreshold = expiryThreshold;
      return this;
    }

    /**
     * Sets how long after a failed attempt an expired peer is not resolved again when it is read.
     *
     * @param retryDelay the retry delay
     * @return this builder
     */
    public @NonNull Builder retryDelay(final @NonNull Duration retryDelay) {
      this.retryDelay = retryDelay;
      return this;
    }

    /**
     * Sets how long a not-found record is kept.
     *
     * @param notFoundTime the time
     * @return this builder
     */
    public @NonNull Builder notFoundTime(final @NonNull Duration notFoundTime) {
      this.notFoundTime = notFoundTime;
      return this;
    }

    /**
     * Sets how long a trust mark type that the issuer did not have is not asked for again.
     *
     * @param missingTrustMarkTime the time
     * @return this builder
     */
    public @NonNull Builder missingTrustMarkTime(final @NonNull Duration missingTrustMarkTime) {
      this.missingTrustMarkTime = missingTrustMarkTime;
      return this;
    }

    /**
     * Sets whether a held peer that the federation no longer knows is kept until it expires.
     *
     * @param keepUntilExpiry whether to keep the peer
     * @return this builder
     */
    public @NonNull Builder keepUntilExpiry(final boolean keepUntilExpiry) {
      this.keepUntilExpiry = keepUntilExpiry;
      return this;
    }

    /**
     * Sets whether a peer that is not held is resolved when it is looked up.
     *
     * @param resolveOnMiss whether to resolve on a miss
     * @return this builder
     */
    public @NonNull Builder resolveOnMiss(final boolean resolveOnMiss) {
      this.resolveOnMiss = resolveOnMiss;
      return this;
    }

    /**
     * Builds the settings.
     *
     * @return the settings
     * @throws IllegalArgumentException if a duration is negative
     */
    public @NonNull FederationPeerSettings build() {
      return new FederationPeerSettings(this.expiryThreshold, this.retryDelay, this.notFoundTime,
          this.missingTrustMarkTime, this.keepUntilExpiry, this.resolveOnMiss);
    }
  }

}
