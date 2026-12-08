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
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.ConfiguredPeerRegistry;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerJobs;
import se.swedenconnect.oidf.base.trust.peer.PeerJobResult;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.oidf.base.trust.peer.PeerState;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Reports the peer registries: for each, the number of peers in each state and the number of retained peers, and the
 * result and time of the latest run of each background job on this node. The status is
 * {@link OidfHealthStatus#WARNING} when the latest run of a job failed for some peers, and {@code UP} otherwise.
 *
 * @author Martin Lindström
 */
public class PeersHealthIndicator extends AbstractHealthIndicator {

  /** The registries. */
  private final List<ConfiguredPeerRegistry> registries;

  /**
   * Constructor.
   *
   * @param registries the registries
   */
  public PeersHealthIndicator(final @NonNull List<ConfiguredPeerRegistry> registries) {
    super("The health check of the peer registries failed");
    this.registries = List.copyOf(Objects.requireNonNull(registries, "registries must not be null"));
  }

  /** {@inheritDoc} */
  @Override
  protected void doHealthCheck(final Health.@NonNull Builder builder) {
    boolean warning = false;
    final Map<String, Object> details = new LinkedHashMap<>();
    for (final ConfiguredPeerRegistry registry : this.registries) {
      final Map<String, Object> state = new LinkedHashMap<>();
      final Map<String, Integer> peers = new LinkedHashMap<>();
      for (final PeerState peerState : PeerState.values()) {
        peers.put(Details.name(peerState), 0);
      }
      int retained = 0;
      for (final PeerRecord peer : registry.getRegistry().getAll()) {
        peers.merge(Details.name(peer.getState()), 1, Integer::sum);
        retained += peer.isRetained() ? 1 : 0;
      }
      peers.put("retained", retained);
      state.put("peers", peers);
      final Map<String, Object> jobs = new LinkedHashMap<>();
      for (final Map.Entry<String, FederationPeerJobs.LatestRun> run : registry.getJobs().getLatestRuns().entrySet()) {
        final PeerJobResult result = run.getValue().result();
        final Map<String, Object> job = new LinkedHashMap<>();
        job.put("time", Details.time(run.getValue().time()));
        job.put("complete", result.isComplete());
        job.put("processed", result.getProcessed());
        job.put("changed", result.getChanged());
        job.put("removed", result.getRemoved());
        job.put("failed", result.getFailed());
        jobs.put(run.getKey(), job);
        warning |= result.getFailed() > 0;
      }
      if (!jobs.isEmpty()) {
        state.put("latest-runs", jobs);
      }
      details.put(registry.getName(), state);
    }
    builder.withDetail("registries", details).status(warning ? OidfHealthStatus.WARNING : Status.UP);
  }

}
