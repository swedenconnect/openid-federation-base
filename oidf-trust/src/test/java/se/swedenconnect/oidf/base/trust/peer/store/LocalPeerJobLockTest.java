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

import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.trust.peer.TestPeers;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;

/**
 * Test cases for {@link LocalPeerJobLock}.
 *
 * @author Martin Lindström
 */
class LocalPeerJobLockTest {

  @Test
  void localLock() {
    final TestPeers.MovableClock clock = new TestPeers.MovableClock();
    final LocalPeerJobLock lock = new LocalPeerJobLock(CLOCK.withClock(clock));
    final PeerJobLock.Lease lease = lock.tryAcquire("job", Duration.ofMinutes(1));
    assertThat(lease).isNotNull();
    assertThat(lock.tryAcquire("job", Duration.ofMinutes(1))).isNull();
    assertThat(lock.tryAcquire("other", Duration.ofMinutes(1))).isNotNull();

    clock.advance(Duration.ofSeconds(50));
    assertThat(lease.extend()).isTrue();
    clock.advance(Duration.ofSeconds(50));
    assertThat(lock.tryAcquire("job", Duration.ofMinutes(1))).isNull();

    clock.advance(Duration.ofSeconds(10));
    final PeerJobLock.Lease taken = lock.tryAcquire("job", Duration.ofMinutes(1));
    assertThat(taken).isNotNull();
    assertThat(lease.extend()).isFalse();
    lease.close();
    assertThat(lock.tryAcquire("job", Duration.ofMinutes(1))).isNull();
    taken.close();
    assertThat(lock.tryAcquire("job", Duration.ofMinutes(1))).isNotNull();
  }

}
