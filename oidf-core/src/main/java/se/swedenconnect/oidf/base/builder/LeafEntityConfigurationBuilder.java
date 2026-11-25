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
package se.swedenconnect.oidf.base.builder;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;

/**
 * Builder for the Entity Configuration of a leaf entity, for example an OpenID Relying Party or OpenID Provider.
 * The {@code authority_hints} claim is required (OpenID Federation 1.0, Section 3.1.2).
 *
 * @author Martin Lindström
 */
public class LeafEntityConfigurationBuilder
    extends AbstractEntityConfigurationBuilder<LeafEntityConfigurationBuilder> {

  /**
   * Constructor.
   *
   * @param entityId the entity identifier
   * @param keys the entity's Federation Entity Keys
   * @throws IllegalArgumentException if the entity identifier is not valid
   */
  public LeafEntityConfigurationBuilder(final @NonNull EntityID entityId,
      final @NonNull FederationEntityKeys keys) {
    super(entityId, keys);
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull LeafEntityConfigurationBuilder self() {
    return this;
  }

  /**
   * Checks that {@code authority_hints} is set.
   */
  @Override
  protected void checkClaims() {
    if (!this.hasAuthorityHints()) {
      throw new IllegalStateException("authority_hints is required in the Entity Configuration of %s"
          .formatted(this.getEntityId()));
    }
  }

}
