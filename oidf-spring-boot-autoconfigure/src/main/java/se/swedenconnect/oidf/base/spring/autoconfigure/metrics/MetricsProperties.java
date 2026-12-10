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
package se.swedenconnect.oidf.base.spring.autoconfigure.metrics;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.metrics.EntityTagPolicy;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.ValidatableProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * The metrics settings, under {@code oidf.metrics}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class MetricsProperties implements ValidatableProperties {

  /** The property that holds these settings. */
  public static final String PROPERTY = OidfConfigurationProperties.PREFIX + ".metrics";

  /**
   * Whether metrics are recorded, when Micrometer is on the class path and the application has a MeterRegistry.
   */
  private boolean enabled = true;

  /**
   * Which calls of the federation client are tagged with the entity identifier, in oidf.federation.calls and as
   * client.name in http.client.requests.
   */
  private EntityTagPolicy.@NonNull Mode entityTag = EntityTagPolicy.Mode.FEDERATION_SERVICES;

  /**
   * Entity identifiers that are always tagged.
   */
  private @NonNull List<String> entities = new ArrayList<>();

  /**
   * Checks that the entities are valid entity identifiers.
   *
   * @param property the full property that holds this object
   * @throws IllegalArgumentException if the settings are not valid
   */
  @Override
  public void validate(final @NonNull String property) throws IllegalArgumentException {
    for (int i = 0; i < this.entities.size(); i++) {
      try {
        EntityIdentifierUtils.parse(this.entities.get(i));
      }
      catch (final InvalidEntityIdentifierException e) {
        throw new IllegalArgumentException("%s.entities[%d] is not a valid entity identifier: %s"
            .formatted(property, i, e.getMessage()), e);
      }
    }
  }

  /**
   * Gives the entity tag policy of these settings.
   *
   * @return the policy
   * @throws IllegalArgumentException if an entity is not a valid entity identifier
   */
  public @NonNull EntityTagPolicy toEntityTagPolicy() throws IllegalArgumentException {
    final List<EntityID> ids = new ArrayList<>();
    for (final String entity : this.entities) {
      try {
        ids.add(EntityIdentifierUtils.parse(entity));
      }
      catch (final InvalidEntityIdentifierException e) {
        throw new IllegalArgumentException(e.getMessage(), e);
      }
    }
    return new EntityTagPolicy(this.entityTag, ids);
  }

  /**
   * Tells whether metrics are recorded.
   *
   * @return whether metrics are recorded
   */
  public boolean isEnabled() {
    return this.enabled;
  }

  /**
   * Sets whether metrics are recorded.
   *
   * @param enabled whether metrics are recorded
   */
  public void setEnabled(final boolean enabled) {
    this.enabled = enabled;
  }

  /**
   * Gets which calls are tagged with the entity identifier.
   *
   * @return the mode
   */
  public EntityTagPolicy.@NonNull Mode getEntityTag() {
    return this.entityTag;
  }

  /**
   * Sets which calls are tagged with the entity identifier.
   *
   * @param entityTag the mode
   */
  public void setEntityTag(final EntityTagPolicy.@NonNull Mode entityTag) {
    this.entityTag = entityTag;
  }

  /**
   * Gets the entity identifiers that are always tagged.
   *
   * @return the entity identifiers
   */
  public @NonNull List<String> getEntities() {
    return this.entities;
  }

  /**
   * Sets the entity identifiers that are always tagged.
   *
   * @param entities the entity identifiers
   */
  public void setEntities(final @NonNull List<String> entities) {
    this.entities = entities;
  }

}
