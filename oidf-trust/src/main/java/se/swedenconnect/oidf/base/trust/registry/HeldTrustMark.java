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
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.time.Instant;
import java.util.Objects;

/**
 * A verified trust mark held for a federation peer: one that resolution found valid, or one that was fetched from its
 * issuer outside resolution. The registry keeps the time of its last known status, so that the status can be checked
 * again when it is too old.
 *
 * @author Martin Lindström
 */
public final class HeldTrustMark {

  /** The trust mark. */
  private final TrustMarkJwt trustMark;

  /** Whether the trust mark was fetched from its issuer outside resolution. */
  private final boolean fetched;

  /** The time of the last known status, or {@code null} if no status is known. */
  private final @Nullable Instant statusTime;

  /**
   * Constructor.
   *
   * @param trustMark the trust mark
   * @param fetched whether the trust mark was fetched from its issuer outside resolution
   * @param statusTime the time of the last known status, or {@code null} if no status is known
   */
  HeldTrustMark(final @NonNull TrustMarkJwt trustMark, final boolean fetched, final @Nullable Instant statusTime) {
    this.trustMark = Objects.requireNonNull(trustMark, "trustMark must not be null");
    this.fetched = fetched;
    this.statusTime = statusTime;
  }

  /**
   * Gets the trust mark.
   *
   * @return the trust mark
   */
  public @NonNull TrustMarkJwt getTrustMark() {
    return this.trustMark;
  }

  /**
   * Gets the trust mark type.
   *
   * @return the trust mark type
   */
  public @NonNull String getTrustMarkType() {
    return this.trustMark.getTrustMarkType();
  }

  /**
   * Tells whether the trust mark was fetched from its issuer outside resolution, when the application asked for it.
   *
   * @return whether the trust mark was fetched outside resolution
   */
  public boolean isFetched() {
    return this.fetched;
  }

  /**
   * Gets the time of the last known status: the {@code iat} of the last status response.
   *
   * @return the time, or {@code null} if no status is known
   */
  public @Nullable Instant getStatusTime() {
    return this.statusTime;
  }

  /**
   * Tells whether the trust mark has expired.
   *
   * @param now the current time
   * @return whether the trust mark has an {@code exp} that has passed
   */
  public boolean isExpired(final @NonNull Instant now) {
    final Instant expirationTime = this.trustMark.getExpirationTime();
    return expirationTime != null && !now.isBefore(expirationTime);
  }

  /**
   * Gives a copy with another time of the last known status.
   *
   * @param statusTime the time of the last known status
   * @return the copy
   */
  @NonNull HeldTrustMark withStatusTime(final @NonNull Instant statusTime) {
    return new HeldTrustMark(this.trustMark, this.fetched, statusTime);
  }

  /**
   * Gives the trust mark type and whether it was fetched, for logging.
   */
  @Override
  public @NonNull String toString() {
    return "HeldTrustMark[%s%s]".formatted(this.getTrustMarkType(), this.fetched ? ", fetched" : "");
  }

}
