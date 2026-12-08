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
package se.swedenconnect.oidf.base.spring.autoconfigure.actuate;

import org.jspecify.annotations.NonNull;
import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;
import se.swedenconnect.oidf.base.monitor.FederationServiceMonitor;
import se.swedenconnect.oidf.base.monitor.FederationServiceState;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Reports the federation services that the application calls, from the {@link FederationServiceMonitor}: for each
 * service the latest outcome and call, the failures since the latest success, and the latest failure. The status is
 * {@link OidfHealthStatus#WARNING} when the latest call to a service failed, and {@code UP} otherwise.
 *
 * @author Martin Lindström
 */
public class FederationServicesHealthIndicator extends AbstractHealthIndicator {

  /** The monitor. */
  private final FederationServiceMonitor monitor;

  /**
   * Constructor.
   *
   * @param monitor the monitor
   */
  public FederationServicesHealthIndicator(final @NonNull FederationServiceMonitor monitor) {
    super("The health check of the federation services failed");
    this.monitor = Objects.requireNonNull(monitor, "monitor must not be null");
  }

  /** {@inheritDoc} */
  @Override
  protected void doHealthCheck(final Health.@NonNull Builder builder) {
    final List<Map<String, Object>> services = new ArrayList<>();
    boolean failing = false;
    for (final FederationServiceState state : this.monitor.getStates()) {
      final Map<String, Object> service = new LinkedHashMap<>();
      service.put("endpoint", Details.name(state.getEndpoint()));
      service.put("service", state.getService());
      service.put("latest-outcome", Details.name(state.getLatestOutcome()));
      service.put("latest-call", Details.time(state.getLatestCall()));
      service.put("failures-since-success", state.getFailuresSinceSuccess());
      if (state.getLastFailure() != null) {
        final Map<String, Object> failure = new LinkedHashMap<>();
        failure.put("time", Details.time(state.getLastFailure()));
        Details.putIfSet(failure, "kind", Details.name(state.getLastFailureOutcome()));
        if (state.getLastFailureError() != null) {
          failure.put("error", state.getLastFailureError().message());
        }
        service.put("last-failure", failure);
      }
      failing |= state.isFailing();
      services.add(service);
    }
    builder.withDetail("services", services).status(failing ? OidfHealthStatus.WARNING : Status.UP);
  }

}
