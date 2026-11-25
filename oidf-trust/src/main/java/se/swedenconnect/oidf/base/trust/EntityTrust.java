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
package se.swedenconnect.oidf.base.trust;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The entities that are trusted in one context, for example one federation, with their keys. A Relying Party that is
 * part of several federations has one {@code EntityTrust} for each, and validates a trust chain against one of them.
 * <p>
 * The entities are read each time they are needed, so an implementation may give new keys over time, for example
 * after a key rollover of a Trust Anchor. {@link #of(String, Collection)} gives a fixed set.
 * </p>
 *
 * @author Martin Lindström
 */
public interface EntityTrust {

  /**
   * Gets the name of the context, used in messages and logs.
   *
   * @return the name
   */
  @NonNull String getName();

  /**
   * Gets the trusted entities.
   *
   * @return the trusted entities, not empty
   */
  @NonNull List<TrustedEntity> getTrustedEntities();

  /**
   * Gets a trusted entity.
   *
   * @param entityId the entity identifier
   * @return the trusted entity, or {@code null} if the entity is not trusted in this context
   */
  default @Nullable TrustedEntity getTrustedEntity(final @NonNull EntityID entityId) {
    return this.getTrustedEntities().stream().filter(t -> t.getEntityId().equals(entityId)).findFirst().orElse(null);
  }

  /**
   * Creates a fixed set of trusted entities.
   *
   * @param name the name of the context
   * @param trustedEntities the trusted entities
   * @return the entity trust
   * @throws IllegalArgumentException if the name is blank, there are no trusted entities, or an entity appears twice
   */
  static @NonNull EntityTrust of(final @NonNull String name, final @NonNull Collection<TrustedEntity> trustedEntities) {
    if (Objects.requireNonNull(name, "name must not be null").isBlank()) {
      throw new IllegalArgumentException("name must not be blank");
    }
    final Map<EntityID, TrustedEntity> entities = byEntityId(trustedEntities);
    final List<TrustedEntity> list = List.copyOf(entities.values());
    return new EntityTrust() {

      @Override
      public @NonNull String getName() {
        return name;
      }

      @Override
      public @NonNull List<TrustedEntity> getTrustedEntities() {
        return list;
      }

      @Override
      public @Nullable TrustedEntity getTrustedEntity(final @NonNull EntityID entityId) {
        return entities.get(entityId);
      }

      @Override
      public @NonNull String toString() {
        return "EntityTrust[%s: %s]".formatted(name, entities.keySet());
      }
    };
  }

  /**
   * Creates a fixed set of trusted entities.
   *
   * @param name the name of the context
   * @param trustedEntities the trusted entities
   * @return the entity trust
   * @throws IllegalArgumentException if the name is blank, there are no trusted entities, or an entity appears twice
   */
  static @NonNull EntityTrust of(final @NonNull String name, final @NonNull TrustedEntity... trustedEntities) {
    return of(name, List.of(trustedEntities));
  }

  /**
   * Indexes trusted entities by their entity identifiers.
   *
   * @param trustedEntities the trusted entities
   * @return the trusted entities by entity identifier, in the given order
   * @throws IllegalArgumentException if there are no trusted entities, or an entity appears twice
   */
  private static @NonNull Map<EntityID, TrustedEntity> byEntityId(
      final @NonNull Collection<TrustedEntity> trustedEntities) {
    final Map<EntityID, TrustedEntity> entities = new LinkedHashMap<>();
    for (final TrustedEntity entity : Objects.requireNonNull(trustedEntities, "trustedEntities must not be null")) {
      if (entities.put(Objects.requireNonNull(entity, "trustedEntities must not hold null").getEntityId(), entity)
          != null) {
        throw new IllegalArgumentException("%s appears twice".formatted(entity.getEntityId()));
      }
    }
    if (entities.isEmpty()) {
      throw new IllegalArgumentException("At least one trusted entity is required");
    }
    return entities;
  }

}
