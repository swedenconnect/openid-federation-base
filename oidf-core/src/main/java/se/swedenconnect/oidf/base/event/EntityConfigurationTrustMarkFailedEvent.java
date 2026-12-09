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
import se.swedenconnect.oidf.base.FetchError;

import java.time.Instant;
import java.util.Objects;

/**
 * Published by an Entity Configuration provider when a trust mark for the Entity Configuration could not be fetched
 * from its issuer, or failed the checks.
 *
 * @author Martin Lindström
 */
public class EntityConfigurationTrustMarkFailedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_entity_configuration_trust_mark_failed";

  /** The entity. */
  private final EntityID entityId;

  /** The issuer. */
  private final EntityID issuer;

  /** The trust mark type. */
  private final String trustMarkType;

  /** What went wrong. */
  private final FetchError error;

  /** The error code. */
  private final String errorCode;

  /** Whether the current trust mark is kept. */
  private final boolean kept;

  /**
   * Constructor.
   *
   * @param time when the fetch failed
   * @param entityId the entity the trust mark is for
   * @param issuer the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param error what went wrong; a trust mark that failed the checks is an invalid response
   * @param errorCode the error code of the failure, see {@link se.swedenconnect.oidf.base.ErrorCodes}; for a trust mark
   *     that failed the checks, the code of the check
   * @param kept whether the current trust mark is kept, which it is while it is valid; otherwise the trust mark is
   *     left out of the Entity Configuration
   */
  public EntityConfigurationTrustMarkFailedEvent(final @NonNull Instant time, final @NonNull EntityID entityId,
      final @NonNull EntityID issuer, final @NonNull String trustMarkType, final @NonNull FetchError error,
      final @NonNull String errorCode, final boolean kept) {
    super(time);
    this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
    this.issuer = Objects.requireNonNull(issuer, "issuer must not be null");
    this.trustMarkType = Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    this.error = Objects.requireNonNull(error, "error must not be null");
    this.errorCode = Objects.requireNonNull(errorCode, "errorCode must not be null");
    this.kept = kept;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the entity the trust mark is for.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Gets the trust mark issuer.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getIssuer() {
    return this.issuer;
  }

  /**
   * Gets the trust mark type.
   *
   * @return the type
   */
  public @NonNull String getTrustMarkType() {
    return this.trustMarkType;
  }

  /**
   * Gets what went wrong.
   *
   * @return the error
   */
  public @NonNull FetchError getError() {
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
   * Tells whether the current trust mark is kept in the Entity Configuration. If not, the trust mark is left out.
   *
   * @return whether the current trust mark is kept
   */
  public boolean isKept() {
    return this.kept;
  }

}
