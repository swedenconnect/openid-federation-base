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
package se.swedenconnect.oidf.base.spring.autoconfigure.entity;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.publish.EntityConfigurationEndpoint;
import se.swedenconnect.oidf.base.publish.EntityConfigurationEndpoint.CacheControlConfiguration;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.publish.EntityConfigurationFilter;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Auto-configuration of the publishing of the Entity Configurations of the entities that have
 * {@code publishing.enabled: true}: one {@link EntityConfigurationEndpoint} for all of them, and, in a servlet web
 * application, the {@link EntityConfigurationFilter} that serves them, unless {@code oidf.publishing.register-filter}
 * is false.
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = OidfEntityAutoConfiguration.class)
@EnableConfigurationProperties(OidfConfigurationProperties.class)
@Conditional(OnPublishingCondition.class)
public class OidfPublishingAutoConfiguration {

  /**
   * The order of the filter: just before Spring Security's filter chain, whose default order is -100, so that the
   * Entity Configuration is served without authentication.
   */
  public static final int FILTER_ORDER = -101;

  /**
   * Creates the endpoint that serves the Entity Configurations.
   *
   * @param properties the properties
   * @param beanFactory the bean factory, for the entities
   * @param clockSettings the clock settings
   * @return the endpoint
   * @throws IllegalStateException if the settings cannot be used, for example two entities with the same path
   */
  @Bean
  @ConditionalOnMissingBean
  EntityConfigurationEndpoint oidfEntityConfigurationEndpoint(final OidfConfigurationProperties properties,
      final ListableBeanFactory beanFactory,
      final ClockSettings clockSettings) {
    final PublishingProperties publishing = properties.getPublishing();
    final List<EntityConfigurationProvider> providers = new ArrayList<>();
    final Map<EntityID, String> pathOverrides = new LinkedHashMap<>();
    final Map<EntityID, CacheControlConfiguration> cacheControlOverrides = new LinkedHashMap<>();
    properties.getAllEntities().forEach((name, entityProperties) -> {
      final EntityProperties.Publishing settings = entityProperties.getPublishing();
      if (!settings.isEnabled()) {
        return;
      }
      final FederationEntity entity =
          beanFactory.getBean(FederationEntityFactory.ENTITY_BEAN_PREFIX + name, FederationEntity.class);
      providers.add(Objects.requireNonNull(entity.getProvider()));
      if (settings.getPath() != null) {
        pathOverrides.put(entity.getEntityId(), settings.getPath());
      }
      final CacheControlType cacheControl = settings.getCacheControl();
      if (cacheControl != null) {
        cacheControlOverrides.put(entity.getEntityId(),
            PublishingProperties.toCacheControl(cacheControl, settings.getMaxAge()));
      }
    });
    try {
      return new EntityConfigurationEndpoint(providers, pathOverrides,
          PublishingProperties.toCacheControl(publishing.getCacheControl(), publishing.getMaxAge()),
          cacheControlOverrides, clockSettings);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("The publishing of the Entity Configurations is invalid: " + e.getMessage(), e);
    }
  }

  /**
   * The filter that serves the Entity Configurations, in a servlet web application.
   */
  @Configuration(proxyBeanMethods = false)
  @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
  @ConditionalOnClass(name = "jakarta.servlet.Filter")
  static class FilterConfiguration {

    /**
     * Registers the filter, enabled unless {@code oidf.publishing.register-filter} is false.
     *
     * @param endpoint the endpoint
     * @param properties the properties
     * @return the registration of the filter
     */
    @Bean
    @ConditionalOnMissingBean(name = "oidfEntityConfigurationFilter")
    FilterRegistrationBean<EntityConfigurationFilter> oidfEntityConfigurationFilter(
        final EntityConfigurationEndpoint endpoint, final OidfConfigurationProperties properties) {
      final FilterRegistrationBean<EntityConfigurationFilter> registration =
          new FilterRegistrationBean<>(new EntityConfigurationFilter(endpoint));
      registration.setOrder(FILTER_ORDER);
      registration.setEnabled(properties.getPublishing().isRegisterFilter());
      return registration;
    }
  }

}
