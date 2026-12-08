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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.publish.EntityConfigurationTemplate;

import java.util.Objects;
import java.util.function.Supplier;

/**
 * One of the application's own entities, with what belongs to it: its entity identifier, its Federation Entity Keys,
 * the template of its Entity Configuration, the provider that signs and publishes it, and the federation client that
 * authenticates as the entity.
 * <p>
 * The template is built from the configured metadata, which may come from metadata factories that give new metadata
 * over time, for example, after a key rollover of an OpenID Provider's own keys. {@link #updateTemplate()} builds it
 * again, and when the metadata has changed, gives the new template to the provider, which then signs again.
 * </p>
 *
 * @author Martin Lindström
 */
public class FederationEntity {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(FederationEntity.class);

  /** The name of the entity in the configuration. */
  private final String name;

  /** The Federation Entity Keys. */
  private final FederationEntityKeys keys;

  /** Builds the template from the configured metadata, or {@code null} if it does not change. */
  private final @Nullable Supplier<EntityConfigurationTemplate> templateSource;

  /** The provider, or {@code null} if the Entity Configuration is not published. */
  private final @Nullable EntityConfigurationProvider provider;

  /** The client that authenticates as the entity, or {@code null} if the entity does not authenticate. */
  private final @Nullable FederationClient client;

  /** The current template. */
  private volatile EntityConfigurationTemplate template;

  /**
   * Constructor.
   *
   * @param name the name of the entity in the configuration
   * @param keys the Federation Entity Keys
   * @param template the template of the Entity Configuration
   * @param templateSource builds the template again from the configured metadata, for {@link #updateTemplate()}, or
   *     {@code null} if the template does not change
   * @param provider the provider, or {@code null} if the Entity Configuration is not published
   * @param client the federation client that authenticates as the entity, or {@code null} if the entity does not
   *     authenticate
   * @throws IllegalArgumentException if the provider is for another entity
   */
  public FederationEntity(final @NonNull String name, final @NonNull FederationEntityKeys keys,
      final @NonNull EntityConfigurationTemplate template,
      final @Nullable Supplier<EntityConfigurationTemplate> templateSource,
      final @Nullable EntityConfigurationProvider provider, final @Nullable FederationClient client) {
    this.name = Objects.requireNonNull(name, "name must not be null");
    this.keys = Objects.requireNonNull(keys, "keys must not be null");
    this.template = Objects.requireNonNull(template, "template must not be null");
    this.templateSource = templateSource;
    if (provider != null && !provider.getEntityId().equals(this.template.getEntityId())) {
      throw new IllegalArgumentException("The provider is for %s, not %s"
          .formatted(provider.getEntityId(), this.template.getEntityId()));
    }
    this.provider = provider;
    this.client = client;
  }

  /**
   * Gets the name of the entity in the configuration.
   *
   * @return the name
   */
  public @NonNull String getName() {
    return this.name;
  }

  /**
   * Gets the entity identifier.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntityId() {
    return this.template.getEntityId();
  }

  /**
   * Gets the Federation Entity Keys.
   *
   * @return the keys
   */
  public @NonNull FederationEntityKeys getKeys() {
    return this.keys;
  }

  /**
   * Gets the current template of the Entity Configuration.
   *
   * @return the template
   */
  public @NonNull EntityConfigurationTemplate getTemplate() {
    return this.template;
  }

  /**
   * Gets the provider that signs and publishes the Entity Configuration.
   *
   * @return the provider, or {@code null} if the Entity Configuration is not published
   */
  public @Nullable EntityConfigurationProvider getProvider() {
    return this.provider;
  }

  /**
   * Gets the federation client that authenticates as the entity.
   *
   * @return the client, or {@code null} if the entity does not authenticate
   */
  public @Nullable FederationClient getClient() {
    return this.client;
  }

  /**
   * Builds the template again from the configured metadata. When the metadata has changed, the new template is used,
   * and given to the provider, which signs the Entity Configuration again.
   *
   * @return whether the metadata had changed; always {@code false} if the template does not change
   */
  public synchronized boolean updateTemplate() {
    if (this.templateSource == null) {
      return false;
    }
    final EntityConfigurationTemplate updated = Objects.requireNonNull(this.templateSource.get(),
        "templateSource gave null");
    if (updated.getMetadata().equals(this.template.getMetadata())) {
      log.trace("The metadata of {} has not changed", this.getEntityId());
      return false;
    }
    this.template = updated;
    if (this.provider != null) {
      this.provider.update(updated);
    }
    log.info("The metadata of {} has changed, the Entity Configuration is updated", this.getEntityId());
    return true;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String toString() {
    return "FederationEntity[%s: %s]".formatted(this.name, this.getEntityId());
  }

}
