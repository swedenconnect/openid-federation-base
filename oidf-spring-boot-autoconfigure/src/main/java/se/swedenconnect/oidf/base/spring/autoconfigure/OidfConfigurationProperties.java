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
package se.swedenconnect.oidf.base.spring.autoconfigure;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;
import se.swedenconnect.oidf.base.spring.autoconfigure.actuate.HealthProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.audit.AuditProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.ClientProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.ClockProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.EntityProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.entity.PublishingProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.metrics.MetricsProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.monitor.MonitorProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.peer.PeersProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.ResolverProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustedEntityProperties;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The settings of the OpenID Federation starter, under {@code oidf.}. This class is the root of all settings; each
 * group is a class of its own, which checks its settings when this class checks its own.
 *
 * @author Martin Lindström
 */
@ConfigurationProperties(OidfConfigurationProperties.PREFIX)
public class OidfConfigurationProperties implements InitializingBean {

  /** The name of the entity given with {@code oidf.entity}, in bean names and in actuator output. */
  public static final String DEFAULT_ENTITY_NAME = "default";

  /** The prefix of the properties. */
  public static final String PREFIX = "oidf";

  /**
   * The settings of the clock used in time checks.
   */
  @NestedConfigurationProperty
  private final @NonNull ClockProperties clock = new ClockProperties();

  /**
   * The settings of the federation client.
   */
  @NestedConfigurationProperty
  private final @NonNull ClientProperties client = new ClientProperties();

  /**
   * The trust contexts and the settings for resolving entities.
   */
  @NestedConfigurationProperty
  private final @NonNull TrustProperties trust = new TrustProperties();

  /**
   * The federation resolvers that the application uses.
   */
  @NestedConfigurationProperty
  private final @NonNull ResolverProperties resolver = new ResolverProperties();

  /**
   * The application's own entity, when it is one entity. It cannot be combined with entities.
   */
  @NestedConfigurationProperty
  private @Nullable EntityProperties entity;

  /**
   * The application's own entities by name, when it acts as several entities. It cannot be combined with entity.
   */
  private final @NonNull Map<String, EntityProperties> entities = new LinkedHashMap<>();

  /**
   * The settings for the publishing of the Entity Configurations of all entities.
   */
  @NestedConfigurationProperty
  private final @NonNull PublishingProperties publishing = new PublishingProperties();

  /**
   * The peer registries.
   */
  @NestedConfigurationProperty
  private final @NonNull PeersProperties peers = new PeersProperties();

  /**
   * The monitor of the federation services that the application calls.
   */
  @NestedConfigurationProperty
  private final @NonNull MonitorProperties monitor = new MonitorProperties();

  /**
   * The metrics settings.
   */
  @NestedConfigurationProperty
  private final @NonNull MetricsProperties metrics = new MetricsProperties();

  /**
   * The health settings.
   */
  @NestedConfigurationProperty
  private final @NonNull HealthProperties health = new HealthProperties();

  /**
   * The audit settings.
   */
  @NestedConfigurationProperty
  private final @NonNull AuditProperties audit = new AuditProperties();

  /**
   * Checks the settings of each group, that entity and entities are not both given, that the trust contexts that the
   * resolvers and peer registries name exist, and that the resolvers that the peer registries name are configured.
   *
   * @throws IllegalArgumentException if the settings are not valid
   */
  @Override
  public void afterPropertiesSet() throws IllegalArgumentException {
    this.client.validate(ClientProperties.PROPERTY);
    this.trust.validate(TrustProperties.PROPERTY);
    this.resolver.validate(ResolverProperties.PROPERTY);
    if (this.entity != null && !this.entities.isEmpty()) {
      throw new IllegalArgumentException("%s.entity and %s.entities cannot both be given".formatted(PREFIX, PREFIX));
    }
    if (this.entity != null) {
      this.entity.validate(PREFIX + ".entity");
    }
    this.entities.forEach((name, properties) -> properties.validate("%s.entities.%s".formatted(PREFIX, name)));
    this.publishing.validate(PublishingProperties.PROPERTY);
    this.peers.validate(PeersProperties.PROPERTY);
    this.metrics.validate(MetricsProperties.PROPERTY);
    for (int i = 0; i < this.resolver.getResolvers().size(); i++) {
      final List<String> names = this.resolver.getResolvers().get(i).getTrustContexts();
      for (int j = 0; j < names.size(); j++) {
        if (!this.trust.getContexts().containsKey(names.get(j))) {
          throw new IllegalArgumentException("%s.resolvers[%d].trust-contexts[%d] is '%s', which is not in %s.contexts"
              .formatted(ResolverProperties.PROPERTY, i, j, names.get(j), TrustProperties.PROPERTY));
        }
      }
    }
    final List<String> resolvers =
        this.resolver.getResolvers().stream().map(TrustedEntityProperties::getEntityId).toList();
    this.peers.getRegistries().forEach((name, registry) -> {
      final String property = "%s.registries.%s".formatted(PeersProperties.PROPERTY, name);
      if (!this.trust.getContexts().containsKey(registry.getTrustContext())) {
        throw new IllegalArgumentException("%s.trust-context is '%s', which is not in %s.contexts"
            .formatted(property, registry.getTrustContext(), TrustProperties.PROPERTY));
      }
      if (registry.getResolver() != null && !resolvers.contains(registry.getResolver())) {
        throw new IllegalArgumentException("%s.resolver is %s, which is not in %s.resolvers"
            .formatted(property, registry.getResolver(), ResolverProperties.PROPERTY));
      }
    });
  }

  /**
   * Gives the application's own entities by name: the one of {@code oidf.entity} with the name
   * {@value #DEFAULT_ENTITY_NAME}, or those of {@code oidf.entities}.
   *
   * @return the entities by name, in the order of the configuration
   */
  public @NonNull Map<String, EntityProperties> entitiesByName() {
    return this.entity != null ? Map.of(DEFAULT_ENTITY_NAME, this.entity) : this.entities;
  }

  /**
   * Gives the property that holds an entity, for messages.
   *
   * @param name the name of the entity
   * @return the property
   */
  public @NonNull String entityProperty(final @NonNull String name) {
    return this.entity != null ? PREFIX + ".entity" : "%s.entities.%s".formatted(PREFIX, name);
  }

  /**
   * Gets the settings of the clock.
   *
   * @return the settings of the clock
   */
  public @NonNull ClockProperties getClock() {
    return this.clock;
  }

  /**
   * Gets the settings of the federation client.
   *
   * @return the settings
   */
  public @NonNull ClientProperties getClient() {
    return this.client;
  }

  /**
   * Gets the trust contexts and the settings for resolving entities.
   *
   * @return the settings
   */
  public @NonNull TrustProperties getTrust() {
    return this.trust;
  }

  /**
   * Gets the federation resolvers.
   *
   * @return the settings
   */
  public @NonNull ResolverProperties getResolver() {
    return this.resolver;
  }

  /**
   * Gets the settings for the publishing of the Entity Configurations.
   *
   * @return the settings
   */
  public @NonNull PublishingProperties getPublishing() {
    return this.publishing;
  }

  /**
   * Gets the peer registries.
   *
   * @return the settings
   */
  public @NonNull PeersProperties getPeers() {
    return this.peers;
  }

  /**
   * Gets the monitor of the federation services.
   *
   * @return the settings
   */
  public @NonNull MonitorProperties getMonitor() {
    return this.monitor;
  }

  /**
   * Gets the metrics settings.
   *
   * @return the settings
   */
  public @NonNull MetricsProperties getMetrics() {
    return this.metrics;
  }

  /**
   * Gets the health settings.
   *
   * @return the settings
   */
  public @NonNull HealthProperties getHealth() {
    return this.health;
  }

  /**
   * Gets the audit settings.
   *
   * @return the settings
   */
  public @NonNull AuditProperties getAudit() {
    return this.audit;
  }

  /**
   * Gets the application's own entity.
   *
   * @return the entity, or {@code null} if not set
   */
  public @Nullable EntityProperties getEntity() {
    return this.entity;
  }

  /**
   * Sets the application's own entity.
   *
   * @param entity the entity
   */
  public void setEntity(final @Nullable EntityProperties entity) {
    this.entity = entity;
  }

  /**
   * Gets the application's own entities by name.
   *
   * @return the entities
   */
  public @NonNull Map<String, EntityProperties> getEntities() {
    return this.entities;
  }

}
