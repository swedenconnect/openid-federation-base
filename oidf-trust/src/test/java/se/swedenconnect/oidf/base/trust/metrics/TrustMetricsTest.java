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
package se.swedenconnect.oidf.base.trust.metrics;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.trust.event.ResolveResponseRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustChainRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkRejectedEvent;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link TrustMetrics}.
 *
 * @author Martin Lindström
 */
class TrustMetricsTest {

  private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

  private static final EntityID SUBJECT = new EntityID("https://rp.example.com");

  private static final EntityID TRUST_ANCHOR = new EntityID("https://ta.example.com");

  private static final EntityID RESOLVER = new EntityID("https://resolver.example.com");

  private static final String TYPE = "https://tm.example.com/certified";

  @Test
  void rejectedTrustChainsAreCountedPerReason() {
    final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    final TrustMetrics metrics = new TrustMetrics(registry);

    metrics.onTrustChainRejected(this.chainRejected(TrustChainRejectedEvent.Reason.UNTRUSTED_TRUST_ANCHOR));
    metrics.onTrustChainRejected(this.chainRejected(TrustChainRejectedEvent.Reason.UNTRUSTED_TRUST_ANCHOR));
    metrics.onTrustChainRejected(this.chainRejected(TrustChainRejectedEvent.Reason.TIME));

    assertThat(registry.get(TrustMetrics.TRUST_CHAIN_REJECTED).tags("reason", "untrusted-trust-anchor").counter()
        .count()).isEqualTo(2);
    assertThat(registry.get(TrustMetrics.TRUST_CHAIN_REJECTED).tags("reason", "time").counter().count())
        .isEqualTo(1);
  }

  @Test
  void rejectedTrustMarksAreCountedPerType() {
    final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    final TrustMetrics metrics = new TrustMetrics(registry);

    metrics.onTrustMarkRejected(new TrustMarkRejectedEvent(NOW, SUBJECT, TYPE, null, false,
        TrustMarkRejectedEvent.Reason.NOT_ACTIVE, "Not active"));

    assertThat(registry.get(TrustMetrics.TRUST_MARK_REJECTED).tags("type", TYPE).counter().count())
        .isEqualTo(1);
  }

  @Test
  void rejectedResolveResponsesAreCountedPerResolver() {
    final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    final TrustMetrics metrics = new TrustMetrics(registry);

    metrics.onResolveResponseRejected(new ResolveResponseRejectedEvent(NOW, RESOLVER, SUBJECT, TRUST_ANCHOR,
        ResolveResponseRejectedEvent.Reason.UNKNOWN_KEY, "Unknown key", ErrorCodes.INVALID_SIGNATURE));

    assertThat(registry.get(TrustMetrics.RESOLVE_RESPONSE_REJECTED).tags("resolver", RESOLVER.getValue()).counter()
        .count()).isEqualTo(1);
  }

  @Test
  @SuppressWarnings("DataFlowIssue")
  void registryIsRequired() {
    assertThatThrownBy(() -> new TrustMetrics(null)).isInstanceOf(NullPointerException.class);
  }

  private TrustChainRejectedEvent chainRejected(final TrustChainRejectedEvent.Reason reason) {
    return new TrustChainRejectedEvent(NOW, SUBJECT, TRUST_ANCHOR, "default", reason, "Rejected");
  }

}
