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

import java.util.Objects;

/**
 * The result of a background job of the peer registry, see {@link FederationPeerJobs}.
 *
 * @author Martin Lindström
 */
public final class PeerJobResult {

  /** The name of the job. */
  private final String job;

  /** Whether the job ran, which it does not when another node holds its lock. */
  private final boolean run;

  /** Whether the job went through all its work. */
  private final boolean complete;

  /** The number of peers the job looked at. */
  private final int processed;

  /** The number of peers the job changed. */
  private final int changed;

  /** The number of records the job removed. */
  private final int removed;

  /** The number of peers the job could not handle. */
  private final int failed;

  /**
   * Constructor.
   *
   * @param job the name of the job
   * @param run whether the job ran, which it does not when another node holds its lock
   * @param complete whether the job went through all its work; not when it lost its lock, or when a discovery was
   *     incomplete
   * @param processed the number of peers the job looked at
   * @param changed the number of peers the job changed, for example resolved again
   * @param removed the number of records the job removed
   * @param failed the number of peers the job could not handle, for example because a resolution failed
   */
  public PeerJobResult(final @NonNull String job, final boolean run, final boolean complete, final int processed,
      final int changed, final int removed, final int failed) {
    this.job = Objects.requireNonNull(job, "job must not be null");
    this.run = run;
    this.complete = complete;
    this.processed = processed;
    this.changed = changed;
    this.removed = removed;
    this.failed = failed;
  }

  /**
   * Gets the name of the job.
   *
   * @return the name
   */
  public @NonNull String getJob() {
    return this.job;
  }

  /**
   * Tells whether the job ran. It does not when another node holds its lock.
   *
   * @return whether the job ran
   */
  public boolean isRun() {
    return this.run;
  }

  /**
   * Tells whether the job went through all its work. It does not when it lost its lock, and a discovery job is not
   * complete when a discovery was incomplete.
   *
   * @return whether the job is complete
   */
  public boolean isComplete() {
    return this.complete;
  }

  /**
   * Gets the number of peers the job looked at.
   *
   * @return the number
   */
  public int getProcessed() {
    return this.processed;
  }

  /**
   * Gets the number of peers the job changed, for example resolved again or with a trust mark removed.
   *
   * @return the number
   */
  public int getChanged() {
    return this.changed;
  }

  /**
   * Gets the number of records the job removed.
   *
   * @return the number
   */
  public int getRemoved() {
    return this.removed;
  }

  /**
   * Gets the number of peers the job could not handle, for example because a resolution failed.
   *
   * @return the number
   */
  public int getFailed() {
    return this.failed;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String toString() {
    return "%s: run=%s, complete=%s, processed=%d, changed=%d, removed=%d, failed=%d"
        .formatted(this.job, this.run, this.complete, this.processed, this.changed, this.removed, this.failed);
  }

}
