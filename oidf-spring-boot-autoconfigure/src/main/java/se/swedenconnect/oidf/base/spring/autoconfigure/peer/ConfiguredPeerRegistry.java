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
package se.swedenconnect.oidf.base.spring.autoconfigure.peer;

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerJobs;
import se.swedenconnect.oidf.base.trust.peer.PeerRegistry;

import java.util.Objects;

/**
 * A peer registry configured in {@code oidf.peers.registries}, with the background jobs of its federation peers and
 * the settings of when they run.
 *
 * @author Martin Lindström
 */
public class ConfiguredPeerRegistry {

  /** The name of the registry in the configuration. */
  private final String name;

  /** The registry. */
  private final PeerRegistry registry;

  /** The background jobs of the federation peers. */
  private final FederationPeerJobs jobs;

  /** The settings of when the jobs run. */
  private final PeersProperties.Jobs schedule;

  /**
   * Constructor.
   *
   * @param name the name of the registry in the configuration
   * @param registry the registry
   * @param jobs the background jobs of the federation peers
   * @param schedule the settings of when the jobs run
   */
  public ConfiguredPeerRegistry(final @NonNull String name, final @NonNull PeerRegistry registry,
      final @NonNull FederationPeerJobs jobs, final PeersProperties.@NonNull Jobs schedule) {
    this.name = Objects.requireNonNull(name, "name must not be null");
    this.registry = Objects.requireNonNull(registry, "registry must not be null");
    this.jobs = Objects.requireNonNull(jobs, "jobs must not be null");
    this.schedule = Objects.requireNonNull(schedule, "schedule must not be null");
  }

  /**
   * Gets the name of the registry in the configuration.
   *
   * @return the name
   */
  public @NonNull String getName() {
    return this.name;
  }

  /**
   * Gets the registry.
   *
   * @return the registry
   */
  public @NonNull PeerRegistry getRegistry() {
    return this.registry;
  }

  /**
   * Gets the background jobs of the federation peers.
   *
   * @return the jobs
   */
  public @NonNull FederationPeerJobs getJobs() {
    return this.jobs;
  }

  /**
   * Gets the settings of when the jobs run.
   *
   * @return the settings
   */
  public PeersProperties.@NonNull Jobs getSchedule() {
    return this.schedule;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String toString() {
    return "ConfiguredPeerRegistry[%s]".formatted(this.name);
  }

}
