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

import java.time.Instant;
import java.util.Objects;

/**
 * The result of a {@link PeerValidator}: valid with the application's data, or invalid with a reason, optionally the
 * application's data (for example data kept from the previous record), and optionally an earlier time to check the peer
 * again, for a problem that may soon go away, such as keys that could not be fetched.
 *
 * @param valid whether the peer is valid
 * @param reason why the peer is invalid, or {@code null} if it is valid
 * @param data the application's data, or {@code null}
 * @param recheckTime when an invalid peer is checked again, or {@code null} for at its next renewal
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public record PeerValidation<D>(boolean valid, @Nullable String reason, @Nullable D data,
    @Nullable Instant recheckTime) {

  /**
   * Constructor.
   *
   * @param valid whether the peer is valid
   * @param reason why the peer is invalid, or {@code null} if it is valid
   * @param data the application's data, or {@code null}
   * @param recheckTime when an invalid peer is checked again, or {@code null}
   * @throws IllegalArgumentException if an invalid result has no reason, or a valid one has a reason or recheck time
   */
  public PeerValidation {
    if (!valid && reason == null) {
      throw new IllegalArgumentException("An invalid result must have a reason");
    }
    if (valid && (reason != null || recheckTime != null)) {
      throw new IllegalArgumentException("A valid result has no reason and no recheck time");
    }
  }

  /**
   * Gives a valid result.
   *
   * @param data the application's data, or {@code null}
   * @param <D> the type of the application's data
   * @return the result
   */
  public static <D> @NonNull PeerValidation<D> valid(final @Nullable D data) {
    return new PeerValidation<>(true, null, data, null);
  }

  /**
   * Gives an invalid result.
   *
   * @param reason why the peer is invalid
   * @param data the application's data, or {@code null}
   * @param recheckTime when the peer is checked again, or {@code null} for at its next renewal
   * @param <D> the type of the application's data
   * @return the result
   */
  public static <D> @NonNull PeerValidation<D> invalid(final @NonNull String reason, final @Nullable D data,
      final @Nullable Instant recheckTime) {
    return new PeerValidation<>(false, Objects.requireNonNull(reason, "reason must not be null"), data, recheckTime);
  }

}
