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

import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Published by an Entity Configuration provider when it has signed the entity's Entity Configuration.
 *
 * @author Martin Lindström
 */
public class EntityConfigurationSignedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_entity_configuration_signed";

  /** The entity. */
  private final EntityID entityId;

  /** The {@code iat} of the Entity Configuration. */
  private final Instant issueTime;

  /** The {@code exp} of the Entity Configuration. */
  private final Instant expirationTime;

  /** Why the Entity Configuration was signed. */
  private final Set<Reason> reasons;

  /**
   * Constructor.
   *
   * @param time when the Entity Configuration was signed
   * @param entityId the entity
   * @param issueTime the {@code iat} of the Entity Configuration
   * @param expirationTime the {@code exp} of the Entity Configuration
   * @param reasons why the Entity Configuration was signed, at least one
   * @throws IllegalArgumentException if no reason is given
   */
  public EntityConfigurationSignedEvent(final @NonNull Instant time, final @NonNull EntityID entityId,
      final @NonNull Instant issueTime, final @NonNull Instant expirationTime, final @NonNull Set<Reason> reasons) {
    super(time);
    this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
    this.issueTime = Objects.requireNonNull(issueTime, "issueTime must not be null");
    this.expirationTime = Objects.requireNonNull(expirationTime, "expirationTime must not be null");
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
    return this.entityId;
  }

  /**
   * Gets the {@code iat} of the Entity Configuration.
   *
   * @return the issue time
   */
  public @NonNull Instant getIssueTime() {
    return this.issueTime;
  }

  /**
   * Gets the {@code exp} of the Entity Configuration.
   *
   * @return the expiration time
   */
  public @NonNull Instant getExpirationTime() {
    return this.expirationTime;
  }

  /**
   * Gets why the Entity Configuration was signed. There can be more than one reason, for example when the keys
   * changed and it was also time to renew.
   *
   * @return the reasons, at least one
   */
  public @NonNull Set<Reason> getReasons() {
    return this.reasons;
  }

  /**
   * Why an Entity Configuration was signed.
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
