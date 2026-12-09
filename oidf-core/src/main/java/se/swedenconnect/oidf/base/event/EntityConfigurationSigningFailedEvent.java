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
import java.util.Objects;

/**
 * Published by an Entity Configuration provider when it could not sign the entity's Entity Configuration.
 *
 * @author Martin Lindström
 */
public class EntityConfigurationSigningFailedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_entity_configuration_signing_failed";

  /** The entity. */
  private final EntityID entityId;

  /** What went wrong. */
  private final String error;

  /** The error code. */
  private final String errorCode;

  /** Whether the last signed Entity Configuration is still served. */
  private final boolean lastServed;

  /**
   * Constructor.
   *
   * @param time when the signing failed
   * @param entityId the entity
   * @param error what went wrong
   * @param errorCode the error code of the failure, see {@link se.swedenconnect.oidf.base.ErrorCodes}
   * @param lastServed whether the last signed Entity Configuration is still served, which it is while it is valid;
   *     otherwise the endpoint answers with status 500
   */
  public EntityConfigurationSigningFailedEvent(final @NonNull Instant time, final @NonNull EntityID entityId,
      final @NonNull String error, final @NonNull String errorCode, final boolean lastServed) {
    super(time);
    this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
    this.error = Objects.requireNonNull(error, "error must not be null");
    this.errorCode = Objects.requireNonNull(errorCode, "errorCode must not be null");
    this.lastServed = lastServed;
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
   * Gets what went wrong.
   *
   * @return the error message
   */
  public @NonNull String getError() {
    return this.error;
  }

  /**
   * Gets the error code of the failure, see {@link se.swedenconnect.oidf.base.ErrorCodes}.
   *
   * @return the error code
   */
  public @NonNull String getErrorCode() {
    return this.errorCode;
  }

  /**
   * Tells whether the last signed Entity Configuration is still served. If not, there is no valid Entity
   * Configuration, and the endpoint answers with status 500.
   *
   * @return whether the last signed Entity Configuration is served
   */
  public boolean isLastServed() {
    return this.lastServed;
  }

}
