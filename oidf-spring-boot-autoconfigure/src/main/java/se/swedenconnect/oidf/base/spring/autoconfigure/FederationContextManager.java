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
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.peer.PeerRegistry;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Finds what the application has configured, by name: its trust contexts, its own entities and its peer registries.
 * Each item is also a bean of its own, and an application with one of each injects it by type; with several, it asks
 * the manager.
 *
 * @author Martin Lindström
 */
public class FederationContextManager {

  /** The trust contexts by name. */
  private final Map<String, EntityTrust> trustContexts;

  /** The entities by name. */
  private final Map<String, FederationEntity> entities;

  /** The peer registries by name. */
  private final Map<String, PeerRegistry> peerRegistries;

  /**
   * Constructor.
   *
   * @param trustContexts the trust contexts by name, in the order of the configuration
   * @param entities the application's own entities by name, in the order of the configuration
   * @param peerRegistries the peer registries by name, in the order of the configuration
   */
  public FederationContextManager(final @NonNull Map<String, EntityTrust> trustContexts,
      final @NonNull Map<String, FederationEntity> entities, final @NonNull Map<String, PeerRegistry> peerRegistries) {
    this.trustContexts = Collections.unmodifiableMap(
        new LinkedHashMap<>(Objects.requireNonNull(trustContexts, "trustContexts must not be null")));
    this.entities = Collections.unmodifiableMap(
        new LinkedHashMap<>(Objects.requireNonNull(entities, "entities must not be null")));
    this.peerRegistries = Collections.unmodifiableMap(
        new LinkedHashMap<>(Objects.requireNonNull(peerRegistries, "peerRegistries must not be null")));
  }

  /**
   * Gets a trust context by name.
   *
   * @param name the name
   * @return the trust context, or {@code null} if there is none with the name
   */
  public @Nullable EntityTrust getTrustContext(final @NonNull String name) {
    return this.trustContexts.get(name);
  }

  /**
   * Gets the trust contexts.
   *
   * @return the trust contexts by name, in the order of the configuration
   */
  public @NonNull Map<String, EntityTrust> getTrustContexts() {
    return this.trustContexts;
  }

  /**
   * Gets one of the application's own entities by name.
   *
   * @param name the name, {@value OidfConfigurationProperties#DEFAULT_ENTITY_NAME} for the one of {@code oidf.entity}
   * @return the entity, or {@code null} if there is none with the name
   */
  public @Nullable FederationEntity getEntity(final @NonNull String name) {
    return this.entities.get(name);
  }

  /**
   * Gets the application's own entities.
   *
   * @return the entities by name, in the order of the configuration
   */
  public @NonNull Map<String, FederationEntity> getEntities() {
    return this.entities;
  }

  /**
   * Gets a peer registry by name.
   *
   * @param name the name in {@code oidf.peers.registries}
   * @return the registry, or {@code null} if there is none with the name
   */
  public @Nullable PeerRegistry getPeerRegistry(final @NonNull String name) {
    return this.peerRegistries.get(name);
  }

  /**
   * Gets the peer registries.
   *
   * @return the registries by name, in the order of the configuration
   */
  public @NonNull Map<String, PeerRegistry> getPeerRegistries() {
    return this.peerRegistries;
  }

}
