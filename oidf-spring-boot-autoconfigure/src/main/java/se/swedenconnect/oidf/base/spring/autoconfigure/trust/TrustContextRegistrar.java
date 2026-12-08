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
package se.swedenconnect.oidf.base.spring.autoconfigure.trust;

import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.beans.factory.support.BeanDefinitionRegistryPostProcessor;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.core.env.Environment;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.PrimaryItems;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TrustedEntity;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Registers an {@link EntityTrust} bean for each trust context in {@code oidf.trust.contexts}, named
 * {@value OidfTrustAutoConfiguration#CONTEXT_BEAN_PREFIX}{@code <name>}. The primary context is the only one, or the
 * one with {@code primary: true}. The beans are created from the bound {@link OidfConfigurationProperties}, so that the
 * converters of the application, for example for certificates, are used.
 *
 * @author Martin Lindström
 */
class TrustContextRegistrar implements BeanDefinitionRegistryPostProcessor {

  /** The property that holds the trust contexts. */
  static final String PROPERTY = TrustProperties.PROPERTY + ".contexts";

  /** The environment. */
  private final Environment environment;

  /**
   * Constructor.
   *
   * @param environment the environment
   */
  TrustContextRegistrar(final @NonNull Environment environment) {
    this.environment = Objects.requireNonNull(environment, "environment must not be null");
  }

  /**
   * Registers a bean definition for each trust context.
   *
   * @param registry the registry
   * @throws IllegalStateException if there are several contexts and not exactly one is primary
   */
  @Override
  public void postProcessBeanDefinitionRegistry(final @NonNull BeanDefinitionRegistry registry) {
    final Map<String, Boolean> primaryFlags = PrimaryItems.primaryFlags(this.environment, PROPERTY);
    final String primary = PrimaryItems.select(primaryFlags, PROPERTY, "trust contexts");
    for (final String name : primaryFlags.keySet()) {
      final RootBeanDefinition definition = new RootBeanDefinition(EntityTrust.class);
      definition.setInstanceSupplier(() -> create(name, (BeanFactory) registry));
      definition.setPrimary(name.equals(primary));
      registry.registerBeanDefinition(OidfTrustAutoConfiguration.CONTEXT_BEAN_PREFIX + name, definition);
    }
  }

  /** {@inheritDoc} */
  @Override
  public void postProcessBeanFactory(final @NonNull ConfigurableListableBeanFactory beanFactory) {
  }

  /**
   * Creates the trust context of a name from the bound properties.
   *
   * @param name the name of the context
   * @param beanFactory the bean factory
   * @return the trust context
   * @throws IllegalStateException if the settings cannot be used
   */
  private static @NonNull EntityTrust create(final @NonNull String name, final @NonNull BeanFactory beanFactory) {
    final TrustProperties.TrustContext context = Objects.requireNonNull(
        beanFactory.getBean(OidfConfigurationProperties.class).getTrust().getContexts().get(name));
    final String property = PROPERTY + "." + name + ".trusted-entities";
    final List<TrustedEntity> trustedEntities = new ArrayList<>();
    for (int i = 0; i < context.getTrustedEntities().size(); i++) {
      trustedEntities.add(
          TrustedEntities.create(context.getTrustedEntities().get(i), "%s[%d]".formatted(property, i)));
    }
    try {
      return EntityTrust.of(name, trustedEntities);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("%s: %s".formatted(property, e.getMessage()), e);
    }
  }

}
