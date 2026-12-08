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

import org.junit.jupiter.api.Test;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link FederationJobScheduler}.
 *
 * @author Martin Lindström
 */
class FederationJobSchedulerTest {

  private static final Duration SHORT = Duration.ofMillis(10);

  @Test
  void runsJobsOnItsOwnScheduler() throws Exception {
    final CountDownLatch first = new CountDownLatch(3);
    final CountDownLatch failing = new CountDownLatch(3);
    final FederationJobScheduler scheduler = new FederationJobScheduler(List.of(
        new FederationJobScheduler.Job("first", SHORT, first::countDown),
        new FederationJobScheduler.Job("failing", SHORT, () -> {
          failing.countDown();
          throw new IllegalStateException("failed");
        })), null);
    assertThat(scheduler.isRunning()).isFalse();

    scheduler.start();
    scheduler.start();
    assertThat(scheduler.isRunning()).isTrue();
    assertThat(first.await(5, TimeUnit.SECONDS)).isTrue();
    assertThat(failing.await(5, TimeUnit.SECONDS)).isTrue();

    scheduler.stop();
    assertThat(scheduler.isRunning()).isFalse();
    scheduler.stop();
  }

  @Test
  void stopCancelsTheJobs() throws Exception {
    final AtomicInteger runs = new AtomicInteger();
    final CountDownLatch started = new CountDownLatch(1);
    final FederationJobScheduler scheduler = new FederationJobScheduler(List.of(
        new FederationJobScheduler.Job("counting", SHORT, () -> {
          runs.incrementAndGet();
          started.countDown();
        })), null);
    scheduler.start();
    assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
    scheduler.stop();
    final int afterStop = runs.get();
    Thread.sleep(100);
    assertThat(runs.get()).isEqualTo(afterStop);
  }

  @Test
  void usesTheApplicationsScheduler() throws Exception {
    final ThreadPoolTaskScheduler taskScheduler = new ThreadPoolTaskScheduler();
    taskScheduler.setThreadNamePrefix("app-");
    taskScheduler.initialize();
    try {
      final CountDownLatch ran = new CountDownLatch(1);
      final StringBuilder thread = new StringBuilder();
      final FederationJobScheduler scheduler = new FederationJobScheduler(List.of(
          new FederationJobScheduler.Job("job", Duration.ofHours(1), () -> {
            thread.append(Thread.currentThread().getName());
            ran.countDown();
          })), taskScheduler);
      scheduler.start();
      assertThat(ran.await(5, TimeUnit.SECONDS)).isTrue();
      assertThat(thread.toString()).startsWith("app-");
      scheduler.stop();
      assertThat(taskScheduler.getScheduledExecutor().isShutdown()).isFalse();
      assertThat(scheduler.getJobs()).extracting(FederationJobScheduler.Job::name).containsExactly("job");
    }
    finally {
      taskScheduler.shutdown();
    }
  }

  @Test
  void noJobs() {
    final FederationJobScheduler scheduler = new FederationJobScheduler(List.of(), null);
    scheduler.start();
    assertThat(scheduler.isRunning()).isTrue();
    scheduler.stop();
    assertThat(scheduler.isRunning()).isFalse();
  }

  @Test
  void invalidJobs() {
    final Runnable task = () -> {
    };
    assertThatThrownBy(() -> new FederationJobScheduler.Job("job", Duration.ZERO, task))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("job");
    assertThatThrownBy(() -> new FederationJobScheduler(List.of(new FederationJobScheduler.Job("job", SHORT, task),
        new FederationJobScheduler.Job("job", SHORT, task)), null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("twice");
  }

}
