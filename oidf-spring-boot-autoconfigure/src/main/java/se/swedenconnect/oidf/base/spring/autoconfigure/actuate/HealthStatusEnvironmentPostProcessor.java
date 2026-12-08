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
import org.jspecify.annotations.Nullable;
import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import java.util.Map;

/**
 * Adds the health status order with {@link OidfHealthStatus#WARNING} as a default property, unless
 * {@code oidf.health.status-defaults} is false. It is added last, so that the application's own
 * {@code management.endpoint.health.status.order} overrides it.
 *
 * @author Martin Lindström
 */
public class HealthStatusEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

  /** The property that orders the health statuses. */
  public static final String STATUS_ORDER_PROPERTY = "management.endpoint.health.status.order";

  /** The status order with {@code WARNING} between {@code OUT_OF_SERVICE} and {@code UP}. */
  public static final String DEFAULT_STATUS_ORDER = "DOWN,OUT_OF_SERVICE,WARNING,UP,UNKNOWN";

  /** The name of the property source with the default. */
  public static final String PROPERTY_SOURCE_NAME = "oidfHealthDefaults";

  /**
   * Adds the status order as a default, unless it is turned off or already added.
   *
   * @param environment the environment
   * @param application the application, or {@code null}
   */
  @Override
  public void postProcessEnvironment(final @NonNull ConfigurableEnvironment environment,
      final @Nullable SpringApplication application) {
    if (environment.getPropertySources().contains(PROPERTY_SOURCE_NAME)
        || !Binder.get(environment).bind(HealthProperties.PROPERTY + ".status-defaults", Boolean.class)
            .orElse(true)) {
      return;
    }
    environment.getPropertySources().addLast(
        new MapPropertySource(PROPERTY_SOURCE_NAME, Map.of(STATUS_ORDER_PROPERTY, DEFAULT_STATUS_ORDER)));
  }

  /** {@inheritDoc} */
  @Override
  public int getOrder() {
    return Ordered.LOWEST_PRECEDENCE;
  }

}
