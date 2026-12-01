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
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Decides which federation peers the renewal job resolves again. A peer that has expired, or an invalid peer whose
 * recheck time has passed, is always resolved again; the strategy decides for the others.
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface PeerUpdateStrategy {

  /**
   * Tells whether a peer is due to be resolved again.
   *
   * @param peer a valid or invalid federation peer
   * @param now the current time
   * @return whether the peer is resolved again
   */
  boolean isDue(final @NonNull PeerRecord<?> peer, final @NonNull Instant now);

  /**
   * Gives the default strategy, {@code lifetimeFactor(0.5)}.
   *
   * @return the strategy
   */
  static @NonNull PeerUpdateStrategy defaultStrategy() {
    return lifetimeFactor(0.5);
  }

  /**
   * Gives a strategy that renews a peer when a share of the lifetime of its Entity Configuration remains, counted from
   * its {@code iat} and {@code exp}. With 0.5 a peer is renewed when half its lifetime remains, and with 1 at every
   * renewal run.
   *
   * @param factor the share of the lifetime that remains when the peer is renewed, greater than 0 and at most 1
   * @return the strategy
   * @throws IllegalArgumentException if the factor is out of range
   */
  static @NonNull PeerUpdateStrategy lifetimeFactor(final double factor) {
    if (!(factor > 0 && factor <= 1)) {
      throw new IllegalArgumentException("factor must be greater than 0 and at most 1");
    }
    return (peer, now) -> {
      final ResolvedEntity resolved = peer.getResolvedEntity();
      if (resolved == null) {
        return false;
      }
      final EntityConfigurationJwt configuration = resolved.getTrustChain().getSubjectConfiguration();
      final Duration lifetime = Duration.between(configuration.getIssueTime(), configuration.getExpirationTime());
      final Duration remaining = Duration.ofMillis((long) (lifetime.toMillis() * factor));
      return !now.isBefore(configuration.getExpirationTime().minus(remaining));
    };
  }

  /**
   * Gives a strategy that renews a peer when a fixed time has passed since it was last resolved.
   *
   * @param interval the time between resolutions
   * @return the strategy
   * @throws IllegalArgumentException if the interval is negative
   */
  static @NonNull PeerUpdateStrategy interval(final @NonNull Duration interval) {
    if (Objects.requireNonNull(interval, "interval must not be null").isNegative()) {
      throw new IllegalArgumentException("interval must not be negative");
    }
    return (peer, now) -> peer.getResolvedAt() == null || !now.isBefore(peer.getResolvedAt().plus(interval));
  }

}
