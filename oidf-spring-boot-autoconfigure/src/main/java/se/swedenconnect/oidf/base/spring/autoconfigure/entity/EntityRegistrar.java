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

import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.beans.factory.support.BeanDefinitionRegistryPostProcessor;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.core.env.Environment;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.PrimaryItems;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Registers the beans of the application's own entities in {@code oidf.entity} or {@code oidf.entities}. For an entity
 * named {@code <name>} ({@value OidfConfigurationProperties#DEFAULT_ENTITY_NAME} for {@code oidf.entity}), they are:
 * <ul>
 * <li>{@code oidf.entities.<name>}: the {@link FederationEntity};</li>
 * <li>{@code oidf.entities.<name>.keys}: its {@link FederationEntityKeys};</li>
 * <li>{@code oidf.entities.<name>.client}: its authenticating {@link FederationClient}, with client
 * authentication;</li>
 * <li>{@code oidf.entities.<name>.provider}: its {@link EntityConfigurationProvider}, with publishing.</li>
 * </ul>
 * <p>
 * The beans of the primary entity, the only one or the one with {@code primary: true}, are primary. When an entity
 * authenticates but the primary entity does not, the starter's own federation client is made primary, so that a
 * {@link FederationClient} injected by type does not authenticate as another entity.
 * </p>
 * <p>
 * The template of the Entity Configuration is not a bean of its own, since it changes when the metadata factories give
 * new metadata. It is read with {@link FederationEntity#getTemplate()}.
 * </p>
 *
 * @author Martin Lindström
 */
class EntityRegistrar implements BeanDefinitionRegistryPostProcessor {

  /** The name of the starter's federation client bean. */
  static final String CLIENT_BEAN = "oidfFederationClient";

  /** The environment. */
  private final Environment environment;

  /**
   * Constructor.
   *
   * @param environment the environment
   */
  EntityRegistrar(final @NonNull Environment environment) {
    this.environment = Objects.requireNonNull(environment, "environment must not be null");
  }

  /**
   * Registers the bean definitions of each entity.
   *
   * @param registry the registry
   * @throws IllegalStateException if both an entity and entities are given, or there are several entities and not
   *     exactly one is primary
   */
  @Override
  public void postProcessBeanDefinitionRegistry(final @NonNull BeanDefinitionRegistry registry) {
    final String single = OidfConfigurationProperties.PREFIX + ".entity";
    final String multiple = OidfConfigurationProperties.PREFIX + ".entities";
    final boolean singleGiven = !PrimaryItems.names(this.environment, single).isEmpty();
    final Map<String, Boolean> primaryFlags = PrimaryItems.primaryFlags(this.environment, multiple);
    if (singleGiven && !primaryFlags.isEmpty()) {
      throw new IllegalStateException("%s and %s cannot both be given".formatted(single, multiple));
    }
    final Map<String, String> entities = new LinkedHashMap<>();
    if (singleGiven) {
      entities.put(OidfConfigurationProperties.DEFAULT_ENTITY_NAME, single);
    }
    else {
      primaryFlags.keySet().forEach(name -> entities.put(name, multiple + "." + name));
    }
    final String primary = singleGiven
        ? OidfConfigurationProperties.DEFAULT_ENTITY_NAME
        : PrimaryItems.select(primaryFlags, multiple, "entities");

    final ListableBeanFactory beanFactory = (ListableBeanFactory) registry;
    boolean anyClient = false;
    boolean primaryClient = false;
    for (final Map.Entry<String, String> entry : entities.entrySet()) {
      final String name = entry.getKey();
      final boolean isPrimary = name.equals(primary);
      final String entityBean = FederationEntityFactory.ENTITY_BEAN_PREFIX + name;
      register(registry, entityBean, FederationEntity.class, isPrimary, () -> {
        final OidfConfigurationProperties properties = beanFactory.getBean(OidfConfigurationProperties.class);
        return FederationEntityFactory.create(name, Objects.requireNonNull(properties.getAllEntities().get(name)),
            properties.entityProperty(name), beanFactory);
      });
      register(registry, entityBean + ".keys", FederationEntityKeys.class, isPrimary,
          part(beanFactory, entityBean, FederationEntity::getKeys));
      if (PrimaryItems.flag(this.environment, entry.getValue() + ".client-authentication")) {
        register(registry, entityBean + ".client", FederationClient.class, isPrimary,
            part(beanFactory, entityBean, FederationEntity::getClient));
        anyClient = true;
        primaryClient |= isPrimary;
      }
      if (PrimaryItems.flag(this.environment, entry.getValue() + ".publishing.enabled")) {
        register(registry, entityBean + ".provider", EntityConfigurationProvider.class, isPrimary,
            part(beanFactory, entityBean, FederationEntity::getProvider));
      }
    }
    if (anyClient && !primaryClient && registry.containsBeanDefinition(CLIENT_BEAN)) {
      registry.getBeanDefinition(CLIENT_BEAN).setPrimary(true);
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

  /**
   * Gives a supplier of a part of an entity.
   *
   * @param <T> the type of the part
   * @param beanFactory the bean factory
   * @param entityBean the name of the entity's bean
   * @param getter gets the part from the entity
   * @return the supplier
   */
  private static <T> @NonNull Supplier<T> part(final @NonNull ListableBeanFactory beanFactory,
      final @NonNull String entityBean, final @NonNull Function<FederationEntity, T> getter) {
    return () -> Objects.requireNonNull(getter.apply(beanFactory.getBean(entityBean, FederationEntity.class)));
  }

}
