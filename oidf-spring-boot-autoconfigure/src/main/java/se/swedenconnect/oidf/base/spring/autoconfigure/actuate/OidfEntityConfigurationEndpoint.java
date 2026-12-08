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
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.actuate.endpoint.annotation.WriteOperation;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationContextManager;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The {@value #ID} endpoint, which shows the state of the Entity Configuration of each of the application's entities
 * that publishes one, and renews an entity's Entity Configuration on request: its metadata is read again from the
 * metadata factories, its trust marks are fetched again, and it is signed again.
 *
 * @author Martin Lindström
 */
@Endpoint(id = OidfEntityConfigurationEndpoint.ID)
public class OidfEntityConfigurationEndpoint {

  /** The identifier of the endpoint. */
  public static final String ID = "oidf-entity-configuration";

  /** The context manager, which holds the entities. */
  private final FederationContextManager manager;

  /**
   * Constructor.
   *
   * @param manager the context manager, which holds the entities
   */
  public OidfEntityConfigurationEndpoint(final @NonNull FederationContextManager manager) {
    this.manager = Objects.requireNonNull(manager, "manager must not be null");
  }

  /**
   * Gives the state of the Entity Configuration of each entity that publishes one.
   *
   * @return the states by entity name
   */
  @ReadOperation
  public @NonNull Map<String, Object> entities() {
    final Map<String, Object> entities = new LinkedHashMap<>();
    this.manager.getEntities().forEach((name, entity) -> {
      final EntityConfigurationProvider provider = entity.getProvider();
      if (provider != null) {
        entities.put(name, EntityConfigurationState.of(entity, provider.getStatus()));
      }
    });
    return entities;
  }

  /**
   * Gives the state of an entity's Entity Configuration.
   *
   * @param entity the name of the entity
   * @return the state, or {@code null} if the entity is not known or does not publish its Entity Configuration
   */
  @ReadOperation
  public @Nullable Map<String, Object> entity(final @Selector @NonNull String entity) {
    final FederationEntity federationEntity = this.manager.getEntity(entity);
    final EntityConfigurationProvider provider = federationEntity != null ? federationEntity.getProvider() : null;
    return provider != null ? EntityConfigurationState.of(federationEntity, provider.getStatus()) : null;
  }

  /**
   * Renews an entity's Entity Configuration now: the metadata is read again, the trust marks are fetched again, and
   * it is signed again.
   *
   * @param entity the name of the entity
   * @return the state after the renewal, or {@code null} if the entity is not known or does not publish its Entity
   *     Configuration
   */
  @WriteOperation
  public @Nullable Map<String, Object> renew(final @Selector @NonNull String entity) {
    final FederationEntity federationEntity = this.manager.getEntity(entity);
    final EntityConfigurationProvider provider = federationEntity != null ? federationEntity.getProvider() : null;
    if (provider == null) {
      return null;
    }
    federationEntity.updateTemplate();
    provider.renew();
    return EntityConfigurationState.of(federationEntity, provider.getStatus());
  }

}
