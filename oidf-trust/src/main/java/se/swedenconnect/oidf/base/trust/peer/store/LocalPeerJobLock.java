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
package se.swedenconnect.oidf.base.trust.peer.store;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A {@link PeerJobLock} within one application instance, for a store that is not shared between nodes.
 *
 * @author Martin Lindström
 */
public class LocalPeerJobLock implements PeerJobLock {

  /** The holders of the locks, by job. */
  private final ConcurrentHashMap<String, Holder> holders = new ConcurrentHashMap<>();

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   */
  public LocalPeerJobLock(final @Nullable ClockSettings clockSettings) {
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /** {@inheritDoc} */
  @Override
  public @Nullable Lease tryAcquire(final @NonNull String job, final @NonNull Duration leaseTime) {
    Objects.requireNonNull(job, "job must not be null");
    Objects.requireNonNull(leaseTime, "leaseTime must not be null");
    final Holder holder = new Holder(this.clockSettings.now().plus(leaseTime));
    final Holder current = this.holders.compute(job, (name, existing) ->
        existing == null || !this.clockSettings.now().isBefore(existing.until) ? holder : existing);
    return current == holder ? new LocalLease(job, holder, leaseTime) : null;
  }

  /**
   * The holder of a lock, and until when it holds it.
   */
  private static final class Holder {

    /** Until when the lock is held. */
    private volatile Instant until;

    /**
     * Constructor.
     *
     * @param until until when the lock is held
     */
    private Holder(final @NonNull Instant until) {
      this.until = until;
    }
  }

  /**
   * A lease on a local lock.
   */
  private final class LocalLease implements Lease {

    /** The job. */
    private final String job;

    /** The holder. */
    private final Holder holder;

    /** The lease time. */
    private final Duration leaseTime;

    /**
     * Constructor.
     *
     * @param job the job
     * @param holder the holder
     * @param leaseTime the lease time
     */
    private LocalLease(final @NonNull String job, final @NonNull Holder holder, final @NonNull Duration leaseTime) {
      this.job = job;
      this.holder = holder;
      this.leaseTime = leaseTime;
    }

    /** {@inheritDoc} */
    @Override
    public boolean extend() {
      final Instant now = LocalPeerJobLock.this.clockSettings.now();
      final Holder current = LocalPeerJobLock.this.holders.computeIfPresent(this.job, (name, existing) -> {
        if (existing == this.holder && now.isBefore(existing.until)) {
          existing.until = now.plus(this.leaseTime);
        }
        return existing;
      });
      return current == this.holder && now.isBefore(this.holder.until);
    }

    /** {@inheritDoc} */
    @Override
    public void close() {
      LocalPeerJobLock.this.holders.remove(this.job, this.holder);
    }
  }

}
