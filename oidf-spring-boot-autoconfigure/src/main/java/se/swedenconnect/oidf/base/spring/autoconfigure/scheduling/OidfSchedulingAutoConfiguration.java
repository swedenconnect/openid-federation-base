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
package se.swedenconnect.oidf.base.spring.autoconfigure.scheduling;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.scheduling.TaskScheduler;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.OidfEntityAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.ConfiguredPeerRegistry;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.OidfPeerAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.PeersProperties;
import se.swedenconnect.oidf.base.spring.scheduling.FederationJobScheduler;
import se.swedenconnect.oidf.base.spring.scheduling.FederationJobScheduler.Job;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Auto-configuration of the {@link FederationJobScheduler}, which runs the background jobs that have an interval:
 * <ul>
 * <li>for each entity with {@code entity-configuration.refresh-interval}: its template is built again from the
 * metadata factories, and its Entity Configuration is refreshed if it is published;</li>
 * <li>for each peer registry, the jobs in {@code jobs} that have an interval: the renewal, the discovery, the trust
 * mark status check, the plugins and the renewal of the configured peers.</li>
 * </ul>
 * <p>
 * The jobs run on the application's {@link TaskScheduler} if it has exactly one, and otherwise on a single thread of
 * the scheduler's own. Without jobs, the scheduler does nothing.
 * </p>
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = { OidfEntityAutoConfiguration.class, OidfPeerAutoConfiguration.class },
    afterName = "org.springframework.boot.autoconfigure.task.TaskSchedulingAutoConfiguration")
@EnableConfigurationProperties(OidfConfigurationProperties.class)
public class OidfSchedulingAutoConfiguration {

  /**
   * Creates the scheduler with the jobs that have an interval.
   *
   * @param properties the properties
   * @param beanFactory the bean factory, for the entities and the peer registries
   * @param taskScheduler the application's task scheduler
   * @return the scheduler
   */
  @Bean
  @ConditionalOnMissingBean
  FederationJobScheduler oidfFederationJobScheduler(final OidfConfigurationProperties properties,
      final ListableBeanFactory beanFactory, final ObjectProvider<TaskScheduler> taskScheduler) {
    final List<Job> jobs = new ArrayList<>();
    properties.entitiesByName().forEach((name, entity) -> {
      final Duration interval = entity.getEntityConfiguration().getRefreshInterval();
      if (interval != null) {
        final FederationEntity federationEntity =
            beanFactory.getBean(OidfEntityAutoConfiguration.ENTITY_BEAN_PREFIX + name, FederationEntity.class);
        jobs.add(new Job("entity-configuration:" + name, interval, () -> refresh(federationEntity)));
      }
    });
    properties.getPeers().getRegistries().forEach((name, registry) -> {
      final ConfiguredPeerRegistry configured = beanFactory.getBean(
          OidfPeerAutoConfiguration.REGISTRY_BEAN_PREFIX + name + ".configured", ConfiguredPeerRegistry.class);
      final PeersProperties.Jobs schedule = configured.getSchedule();
      final String prefix = "peers:" + name + ":";
      add(jobs, prefix + "renew", schedule.getRenewInterval(), () -> configured.getJobs().renew());
      add(jobs, prefix + "discover", schedule.getDiscoverInterval(), () -> configured.getJobs().discover());
      add(jobs, prefix + "trust-mark-status", schedule.getTrustMarkStatusInterval(),
          () -> configured.getJobs().checkTrustMarkStatus());
      add(jobs, prefix + "plugins", schedule.getPluginsInterval(), () -> configured.getJobs().applyPlugins());
      add(jobs, prefix + "static-peers", schedule.getStaticPeersInterval(),
          () -> configured.getRegistry().renewStaticPeers());
    });
    return new FederationJobScheduler(jobs, taskScheduler.getIfUnique());
  }

  /**
   * Refreshes an entity: builds its template again, and refreshes its Entity Configuration if it is published.
   *
   * @param entity the entity
   */
  private static void refresh(final @NonNull FederationEntity entity) {
    entity.updateTemplate();
    final EntityConfigurationProvider provider = entity.getProvider();
    if (provider != null) {
      provider.refresh();
    }
  }

  /**
   * Adds a job if it has an interval.
   *
   * @param jobs the jobs
   * @param name the name of the job
   * @param interval the interval, or {@code null} if the job is not scheduled
   * @param task the work of the job
   */
  private static void add(final @NonNull List<Job> jobs, final @NonNull String name, final @Nullable Duration interval,
      final @NonNull Runnable task) {
    if (interval != null) {
      jobs.add(new Job(name, interval, task));
    }
  }

}
