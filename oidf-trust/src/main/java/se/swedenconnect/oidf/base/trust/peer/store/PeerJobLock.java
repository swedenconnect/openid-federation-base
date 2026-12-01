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

import java.time.Duration;

/**
 * A lock that makes a background job of the peer registry run on one node at a time. It is provided by the
 * {@link PeerStore}, so that the nodes that share a store also share the lock. A lock is held for a lease time, which
 * the job extends while it runs, so that a lock held by a node that stops is released when its lease runs out.
 *
 * @author Martin Lindström
 */
public interface PeerJobLock {

  /**
   * Acquires the lock of a job, if no one holds it.
   *
   * @param job the name of the job
   * @param leaseTime how long the lock is held unless it is extended or released
   * @return the lease, or {@code null} if the lock is held by someone else
   */
  @Nullable Lease tryAcquire(final @NonNull String job, final @NonNull Duration leaseTime);

  /**
   * A held lock.
   */
  interface Lease extends AutoCloseable {

    /**
     * Extends the lease by the lease time from now.
     *
     * @return {@code true} if the lock is still held, and {@code false} if it was lost, for example because the lease
     *     ran out
     */
    boolean extend();

    /**
     * Releases the lock, if it is still held.
     */
    @Override
    void close();
  }

}
