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
package se.swedenconnect.oidf.base.event;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;

import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Published by an Entity Configuration provider when it has issued the entity's Entity Configuration, that is, signed
 * a new one.
 *
 * @author Martin Lindström
 */
public class EntityConfigurationIssuedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_entity_configuration_issued";

  /** The issued Entity Configuration. */
  private final EntityConfigurationJwt entityConfiguration;

  /** Why the Entity Configuration was issued. */
  private final Set<Reason> reasons;

  /**
   * Constructor.
   *
   * @param time when the Entity Configuration was issued
   * @param entityConfiguration the issued Entity Configuration
   * @param reasons why the Entity Configuration was issued, at least one
   * @throws IllegalArgumentException if no reason is given
   */
  public EntityConfigurationIssuedEvent(final @NonNull Instant time,
      final @NonNull EntityConfigurationJwt entityConfiguration, final @NonNull Set<Reason> reasons)
      throws IllegalArgumentException {
    super(time);
    this.entityConfiguration = Objects.requireNonNull(entityConfiguration, "entityConfiguration must not be null");
    if (Objects.requireNonNull(reasons, "reasons must not be null").isEmpty()) {
      throw new IllegalArgumentException("reasons must not be empty");
    }
    this.reasons = Collections.unmodifiableSet(EnumSet.copyOf(reasons));
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the entity.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntityId() {
    return this.entityConfiguration.getSubject();
  }

  /**
   * Gets the {@code iat} of the Entity Configuration.
   *
   * @return the issue time
   */
  public @NonNull Instant getIssueTime() {
    return this.entityConfiguration.getIssueTime();
  }

  /**
   * Gets the {@code exp} of the Entity Configuration.
   *
   * @return the expiration time
   */
  public @NonNull Instant getExpirationTime() {
    return this.entityConfiguration.getExpirationTime();
  }

  /**
   * Gets the issued Entity Configuration.
   *
   * @return the Entity Configuration
   */
  public @NonNull EntityConfigurationJwt getEntityConfiguration() {
    return this.entityConfiguration;
  }

  /**
   * Gets why the Entity Configuration was issued. There can be more than one reason, for example when the keys
   * changed and it was also time to renew.
   *
   * @return the reasons, at least one
   */
  public @NonNull Set<Reason> getReasons() {
    return this.reasons;
  }

  /**
   * Why an Entity Configuration was issued.
   */
  public enum Reason {

    /** There was no signed Entity Configuration before. */
    FIRST_SIGNING,

    /** The time to renew had come, or the Entity Configuration had expired. */
    RENEWAL_DUE,

    /** The renewal was requested, for example by an operator. */
    RENEWAL_REQUESTED,

    /** The template was replaced. */
    TEMPLATE_REPLACED,

    /** The keys were replaced, or the published keys or the signing key changed. */
    KEYS_CHANGED,

    /** A trust mark was added, replaced or left out. */
    TRUST_MARKS_CHANGED
  }

}
