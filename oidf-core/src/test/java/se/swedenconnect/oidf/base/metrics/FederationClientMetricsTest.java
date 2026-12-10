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
package se.swedenconnect.oidf.base.metrics;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.event.CacheStoreFullEvent;
import se.swedenconnect.oidf.base.event.CacheStoreListener;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent.Outcome;
import se.swedenconnect.oidf.base.event.StaleValueUsedEvent;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link FederationClientMetrics}.
 *
 * @author Martin Lindström
 */
class FederationClientMetricsTest {

  private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

  private static final EntityID RESOLVER = new EntityID("https://resolver.example.com");

  private static final EntityID OP = new EntityID("https://op.example.com");

  @Test
  void callsAreTimedWithEndpointOutcomeAndEntity() {
    final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    final FederationClientMetrics metrics = new FederationClientMetrics(registry, null);

    metrics.onServiceCall(this.call(FederationEndpoint.RESOLVE, RESOLVER, Outcome.SUCCESS, 120));
    metrics.onServiceCall(this.call(FederationEndpoint.RESOLVE, RESOLVER, Outcome.SUCCESS, 80));
    metrics.onServiceCall(this.call(FederationEndpoint.TRUST_MARK_STATUS, RESOLVER, Outcome.ERROR_RESPONSE, 10));

    final Timer resolve = registry.get(FederationClientMetrics.CALLS)
        .tags("endpoint", "resolve", "outcome", "success", "entity", RESOLVER.getValue())
        .timer();
    assertThat(resolve.count()).isEqualTo(2);
    assertThat(resolve.totalTime(TimeUnit.MILLISECONDS)).isEqualTo(200);
    assertThat(registry.get(FederationClientMetrics.CALLS)
        .tags("endpoint", "trust-mark-status", "outcome", "error-response")
        .timer()
        .count()).isEqualTo(1);
  }

  @Test
  void callsThatThePolicyDoesNotTagHaveNoEntity() {
    final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    final FederationClientMetrics metrics = new FederationClientMetrics(registry, null);

    metrics.onServiceCall(this.call(FederationEndpoint.ENTITY_CONFIGURATION, OP, Outcome.UNREACHABLE, 5));
    metrics.onServiceCall(this.call(FederationEndpoint.JWKS_URI, null, Outcome.SUCCESS, 5));

    final List<Timer> timers = List.copyOf(registry.get(FederationClientMetrics.CALLS).timers());
    assertThat(timers).hasSize(2);
    assertThat(timers).allSatisfy(timer -> assertThat(timer.getId().getTag("entity")).isNull());
    assertThat(registry.get(FederationClientMetrics.CALLS)
        .tags("endpoint", "entity-configuration", "outcome", "unreachable")
        .timer()
        .count()).isEqualTo(1);
  }

  @Test
  void listedEntityIsTagged() {
    final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    final FederationClientMetrics metrics =
        new FederationClientMetrics(registry, new EntityTagPolicy(null, List.of(OP)));

    metrics.onServiceCall(this.call(FederationEndpoint.ENTITY_CONFIGURATION, OP, Outcome.SUCCESS, 5));

    assertThat(registry.get(FederationClientMetrics.CALLS)
        .tags("endpoint", "entity-configuration", "entity", OP.getValue())
        .timer()
        .count()).isEqualTo(1);
  }

  @Test
  void staleValuesAndFullStoreAreCounted() {
    final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    final FederationListeners listeners = new FederationListeners()
        .register(new FederationClientMetrics(registry, null));

    listeners.publish(FederationClientListener.class,
        () -> new StaleValueUsedEvent(NOW, FederationEndpoint.FETCH, URI.create("https://ta.example.com/f"), null,
            FetchError.timeout("Timed out"), NOW.minusSeconds(60)),
        FederationClientListener::onStaleValueUsed);
    listeners.publish(CacheStoreListener.class, () -> new CacheStoreFullEvent(NOW, 100),
        CacheStoreListener::onStoreFull);
    listeners.publish(CacheStoreListener.class, () -> new CacheStoreFullEvent(NOW, 100),
        CacheStoreListener::onStoreFull);

    final Counter stale = registry.get(FederationClientMetrics.STALE).tags("endpoint", "fetch").counter();
    assertThat(stale.count()).isEqualTo(1);
    assertThat(registry.get(FederationClientMetrics.FULL).counter().count()).isEqualTo(2);
  }

  @Test
  @SuppressWarnings("DataFlowIssue")
  void registryIsRequired() {
    assertThatThrownBy(() -> new FederationClientMetrics(null, null))
        .isInstanceOf(NullPointerException.class);
  }

  private FederationServiceCallEvent call(final FederationEndpoint endpoint, final EntityID entityId,
      final Outcome outcome, final long millis) {
    return new FederationServiceCallEvent(NOW, endpoint, URI.create("https://example.com/x"), entityId, outcome,
        outcome == Outcome.SUCCESS ? null : FetchError.timeout("Failed"), Duration.ofMillis(millis));
  }

}
