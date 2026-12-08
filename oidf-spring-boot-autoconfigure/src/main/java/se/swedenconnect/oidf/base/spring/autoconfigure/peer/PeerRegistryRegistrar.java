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
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.beans.factory.support.BeanDefinitionRegistryPostProcessor;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.core.env.Environment;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.PrimaryItems;
import se.swedenconnect.oidf.base.trust.peer.FederationPeerJobs;
import se.swedenconnect.oidf.base.trust.peer.PeerRegistry;

import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Registers the beans of the peer registries in {@code oidf.peers.registries}. For a registry named {@code <name>},
 * they are:
 * <ul>
 * <li>{@code oidf.peers.<name>}: the {@link PeerRegistry};</li>
 * <li>{@code oidf.peers.<name>.jobs}: the {@link FederationPeerJobs} of its federation peers;</li>
 * <li>{@code oidf.peers.<name>.configured}: the {@link ConfiguredPeerRegistry}, which holds both with the settings of
 * the jobs.</li>
 * </ul>
 * <p>
 * The beans of the primary registry, the only one or the one with {@code primary: true}, are primary.
 * </p>
 *
 * @author Martin Lindström
 */
class PeerRegistryRegistrar implements BeanDefinitionRegistryPostProcessor {

  /** The environment. */
  private final Environment environment;

  /**
   * Constructor.
   *
   * @param environment the environment
   */
  PeerRegistryRegistrar(final @NonNull Environment environment) {
    this.environment = Objects.requireNonNull(environment, "environment must not be null");
  }

  /**
   * Registers the bean definitions of each registry.
   *
   * @param registry the registry of bean definitions
   * @throws IllegalStateException if there are several registries and not exactly one is primary
   */
  @Override
  public void postProcessBeanDefinitionRegistry(final @NonNull BeanDefinitionRegistry registry)
      throws IllegalStateException {
    final String property = PeersProperties.PROPERTY + ".registries";
    final Map<String, Boolean> primaryFlags = PrimaryItems.primaryFlags(this.environment, property);
    final String primary = PrimaryItems.select(primaryFlags, property, "peer registries");
    final ListableBeanFactory beanFactory = (ListableBeanFactory) registry;
    for (final String name : primaryFlags.keySet()) {
      final boolean isPrimary = name.equals(primary);
      final String bean = OidfPeerAutoConfiguration.REGISTRY_BEAN_PREFIX + name;
      register(registry, bean + ".configured", ConfiguredPeerRegistry.class, isPrimary,
          () -> PeerRegistryFactory.create(name, Objects.requireNonNull(beanFactory
              .getBean(OidfConfigurationProperties.class).getPeers().getRegistries().get(name)), beanFactory));
      register(registry, bean, PeerRegistry.class, isPrimary,
          () -> beanFactory.getBean(bean + ".configured", ConfiguredPeerRegistry.class).getRegistry());
      register(registry, bean + ".jobs", FederationPeerJobs.class, isPrimary,
          () -> beanFactory.getBean(bean + ".configured", ConfiguredPeerRegistry.class).getJobs());
    }
  }

  /** {@inheritDoc} */
  @Override
  public void postProcessBeanFactory(final @NonNull ConfigurableListableBeanFactory beanFactory) {
  }

  /**
   * Registers a bean definition with an instance supplier.
   *
   * @param <T> the type of the bean
   * @param registry the registry
   * @param name the name of the bean
   * @param type the type of the bean
   * @param primary whether the bean is primary
   * @param supplier creates the bean
   */
  private static <T> void register(final @NonNull BeanDefinitionRegistry registry, final @NonNull String name,
      final @NonNull Class<T> type, final boolean primary, final @NonNull Supplier<T> supplier) {
    final RootBeanDefinition definition = new RootBeanDefinition(type);
    definition.setInstanceSupplier(supplier);
    definition.setPrimary(primary);
    registry.registerBeanDefinition(name, definition);
  }

}
