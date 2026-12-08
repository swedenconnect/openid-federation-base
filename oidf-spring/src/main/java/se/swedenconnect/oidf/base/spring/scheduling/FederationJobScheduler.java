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
package se.swedenconnect.oidf.base.spring.scheduling;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ScheduledFuture;

/**
 * Runs the application's OpenID Federation background jobs, for example the refresh of its own Entity Configuration
 * and the jobs of a peer registry, at fixed delays on a Spring {@link TaskScheduler}. Each job runs first when the
 * scheduler starts, and then the given interval after the end of its previous run.
 * <p>
 * The application's {@link TaskScheduler} is used if one is given, so that the application controls the threads and
 * the shutdown in one place. Otherwise the scheduler creates its own single-thread scheduler, which it shuts down when
 * it stops. Either way, the application does not need to enable Spring scheduling.
 * </p>
 * <p>
 * A job that throws is logged at WARN, and runs again at the next interval.
 * </p>
 *
 * @author Martin Lindström
 */
public class FederationJobScheduler implements SmartLifecycle {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(FederationJobScheduler.class);

  /**
   * A job to run.
   *
   * @param name the name of the job, for the logs
   * @param interval the time between the end of one run and the start of the next
   * @param task the work of the job
   */
  public record Job(@NonNull String name, @NonNull Duration interval, @NonNull Runnable task) {

    /**
     * Constructor.
     *
     * @param name the name of the job, for the logs
     * @param interval the time between the end of one run and the start of the next
     * @param task the work of the job
     * @throws IllegalArgumentException if the interval is not positive
     */
    public Job {
      Objects.requireNonNull(name, "name must not be null");
      Objects.requireNonNull(task, "task must not be null");
      if (!Objects.requireNonNull(interval, "interval must not be null").isPositive()) {
        throw new IllegalArgumentException("The interval of the job '%s' must be positive".formatted(name));
      }
    }
  }

  /** The jobs. */
  private final List<Job> jobs;

  /** The scheduler given by the application, or {@code null}. */
  private final @Nullable TaskScheduler applicationScheduler;

  /** The scheduler created by this instance when the application gave none, or {@code null}. */
  private @Nullable ThreadPoolTaskScheduler ownScheduler;

  /** The scheduled jobs, empty when the scheduler is not running. */
  private final List<ScheduledFuture<?>> scheduled = new ArrayList<>();

  /** Whether the scheduler is running. */
  private boolean running;

  /**
   * Constructor.
   *
   * @param jobs the jobs
   * @param taskScheduler the scheduler to run the jobs on, or {@code null} for a single-thread scheduler of its own
   * @throws IllegalArgumentException if two jobs have the same name
   */
  public FederationJobScheduler(final @NonNull List<Job> jobs, final @Nullable TaskScheduler taskScheduler) {
    final Set<String> names = new HashSet<>();
    for (final Job job : Objects.requireNonNull(jobs, "jobs must not be null")) {
      if (!names.add(Objects.requireNonNull(job, "jobs must not hold null").name())) {
        throw new IllegalArgumentException("The job '%s' is given twice".formatted(job.name()));
      }
    }
    this.jobs = List.copyOf(jobs);
    this.applicationScheduler = taskScheduler;
  }

  /**
   * Gets the jobs.
   *
   * @return the jobs
   */
  public @NonNull List<Job> getJobs() {
    return this.jobs;
  }

  /**
   * Schedules the jobs.
   */
  @Override
  public synchronized void start() {
    if (this.running) {
      return;
    }
    TaskScheduler scheduler = this.applicationScheduler;
    if (scheduler == null && !this.jobs.isEmpty()) {
      final ThreadPoolTaskScheduler own = new ThreadPoolTaskScheduler();
      own.setPoolSize(1);
      own.setThreadNamePrefix("oidf-jobs-");
      own.initialize();
      this.ownScheduler = own;
      scheduler = own;
    }
    for (final Job job : this.jobs) {
      this.scheduled.add(Objects.requireNonNull(scheduler).scheduleWithFixedDelay(() -> run(job), job.interval()));
      log.info("Scheduled the OpenID Federation job '{}' with the interval {}{}", job.name(), job.interval(),
          this.ownScheduler != null ? " on its own scheduler" : "");
    }
    this.running = true;
  }

  /**
   * Cancels the jobs, and shuts down the scheduler of its own if one was created. A job that is running is allowed to
   * finish.
   */
  @Override
  public synchronized void stop() {
    if (!this.running) {
      return;
    }
    this.scheduled.forEach(future -> future.cancel(false));
    this.scheduled.clear();
    if (this.ownScheduler != null) {
      this.ownScheduler.shutdown();
      this.ownScheduler = null;
    }
    this.running = false;
    log.debug("Stopped the OpenID Federation jobs");
  }

  /** {@inheritDoc} */
  @Override
  public synchronized boolean isRunning() {
    return this.running;
  }

  /**
   * Runs a job, and logs it if it throws.
   *
   * @param job the job
   */
  private static void run(final @NonNull Job job) {
    log.debug("Running the OpenID Federation job '{}'", job.name());
    final long start = System.nanoTime();
    try {
      job.task().run();
      log.debug("The OpenID Federation job '{}' finished in {} ms", job.name(),
          Duration.ofNanos(System.nanoTime() - start).toMillis());
    }
    catch (final RuntimeException e) {
      log.warn("The OpenID Federation job '{}' failed, and runs again at the next interval: {}", job.name(),
          e.getMessage(), e);
    }
  }

}
