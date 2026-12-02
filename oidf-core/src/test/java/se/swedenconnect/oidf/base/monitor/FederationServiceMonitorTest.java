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
package se.swedenconnect.oidf.base.monitor;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent.Outcome;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link FederationServiceMonitor}, {@link FederationServiceState} and
 * {@link InMemoryFederationServiceStateStore}.
 *
 * @author Martin Lindström
 */
class FederationServiceMonitorTest {

  private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

  private static final EntityID RESOLVER = new EntityID("https://resolver.example.com");

  private static final URI RESOLVE = URI.create("https://resolver.example.com/resolve?sub=x");

  private static final URI TRUST_MARK = URI.create("https://tmi.example.com/tm?sub=x&trust_mark_type=y");

  @Test
  void failureIsNotHiddenByALaterSuccess() {
    final FederationServiceMonitor monitor = new FederationServiceMonitor(null);
    monitor.onServiceCall(this.call(NOW, RESOLVER, RESOLVE, Outcome.SUCCESS, null));
    monitor.onServiceCall(this.call(NOW.plusSeconds(10), RESOLVER, RESOLVE, Outcome.UNREACHABLE,
        FetchError.timeout("Timed out")));
    monitor.onServiceCall(this.call(NOW.plusSeconds(20), RESOLVER, RESOLVE, Outcome.ERROR_RESPONSE,
        FetchError.httpStatus(500, "Server error")));

    FederationServiceState state = monitor.getStates().getFirst();
    assertThat(state.getEndpoint()).isEqualTo(FederationEndpoint.RESOLVE);
    assertThat(state.getService()).isEqualTo(RESOLVER.getValue());
    assertThat(state.isFailing()).isTrue();
    assertThat(state.getLatestOutcome()).isEqualTo(Outcome.ERROR_RESPONSE);
    assertThat(state.getFailuresSinceSuccess()).isEqualTo(2);
    assertThat(state.getLastFailureOutcome()).isEqualTo(Outcome.ERROR_RESPONSE);
    assertThat(state.getLastFailureError()).isNotNull();
    assertThat(state.getLatestDuration()).isEqualTo(Duration.ofMillis(5));

    monitor.onServiceCall(this.call(NOW.plusSeconds(30), RESOLVER, RESOLVE, Outcome.SUCCESS, null));
    state = monitor.getStates().getFirst();
    assertThat(state.isFailing()).isFalse();
    assertThat(state.getFailuresSinceSuccess()).isZero();
    assertThat(state.getLatestCall()).isEqualTo(NOW.plusSeconds(30));
    assertThat(state.getLastFailure()).isEqualTo(NOW.plusSeconds(20));
    assertThat(state.toString()).contains("RESOLVE", RESOLVER.getValue());
  }

  @Test
  void serviceIsTheEntityOrTheUrl() {
    final InMemoryFederationServiceStateStore store = new InMemoryFederationServiceStateStore();
    final FederationServiceMonitor monitor = new FederationServiceMonitor(store);
    monitor.onServiceCall(this.call(NOW, null, TRUST_MARK, Outcome.SUCCESS, null));
    monitor.onServiceCall(this.call(NOW, null, URI.create("https://tmi.example.com/tm?sub=z"), Outcome.SUCCESS,
        null));
    monitor.onServiceCall(this.call(NOW, RESOLVER, RESOLVE, Outcome.SUCCESS, null));

    final List<FederationServiceState> states = store.getStates().stream()
        .sorted(Comparator.comparing(FederationServiceState::getService))
        .toList();
    assertThat(states).extracting(FederationServiceState::getService)
        .containsExactly(RESOLVER.getValue(), "https://tmi.example.com/tm");
  }

  @Test
  void json() throws Exception {
    final FederationServiceMonitor monitor = new FederationServiceMonitor(null);
    monitor.onServiceCall(this.call(NOW, RESOLVER, RESOLVE, Outcome.SUCCESS, null));
    final FederationServiceState success = monitor.getStates().getFirst();
    final FederationServiceState readSuccess = FederationServiceState.parse(success.toJson());
    assertThat(readSuccess.getLastFailure()).isNull();
    assertThat(readSuccess.getLatestCall()).isEqualTo(NOW);

    monitor.onServiceCall(this.call(NOW.plusSeconds(1), RESOLVER, RESOLVE, Outcome.ERROR_RESPONSE,
        FetchError.httpStatus(400, "invalid_request", "Bad")));
    final FederationServiceState failed = monitor.getStates().getFirst();
    final FederationServiceState read = FederationServiceState.parse(failed.toJson());
    assertThat(read.getEndpoint()).isEqualTo(FederationEndpoint.RESOLVE);
    assertThat(read.getService()).isEqualTo(RESOLVER.getValue());
    assertThat(read.getLatestOutcome()).isEqualTo(Outcome.ERROR_RESPONSE);
    assertThat(read.getLatestDuration()).isEqualTo(Duration.ofMillis(5));
    assertThat(read.getLastFailure()).isEqualTo(NOW.plusSeconds(1));
    assertThat(read.getLastFailureOutcome()).isEqualTo(Outcome.ERROR_RESPONSE);
    assertThat(read.getLastFailureError()).isEqualTo(FetchError.httpStatus(400, "invalid_request", "Bad"));
    assertThat(read.getFailuresSinceSuccess()).isOne();

    assertThatThrownBy(() -> FederationServiceState.parse("{}")).isInstanceOf(java.text.ParseException.class);
    assertThatThrownBy(() -> FederationServiceState.parse(failed.toJson().replace("RESOLVE", "OTHER")))
        .isInstanceOf(java.text.ParseException.class);
  }

  @Test
  void stateChecks() {
    assertThatThrownBy(() -> new FederationServiceState(FederationEndpoint.RESOLVE, "s", Outcome.SUCCESS, NOW,
        Duration.ZERO, null, null, null, -1)).isInstanceOf(IllegalArgumentException.class);
  }

  private FederationServiceCallEvent call(final Instant time, final EntityID entityId, final URI uri,
      final Outcome outcome, final FetchError error) {
    final FederationEndpoint endpoint = uri.getPath().equals("/resolve")
        ? FederationEndpoint.RESOLVE
        : FederationEndpoint.TRUST_MARK;
    return new FederationServiceCallEvent(time, endpoint, uri, entityId, outcome, error, Duration.ofMillis(5));
  }

}
