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
package se.swedenconnect.oidf.base.trust.event;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.event.FederationEvent;

import java.time.Instant;
import java.util.Objects;

/**
 * Published by the trust mark collector when a trust mark is not accepted, whether the entity presented it or it was
 * fetched from the issuer.
 *
 * @author Martin Lindström
 */
public class TrustMarkRejectedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_trust_mark_rejected";

  /** Why a trust mark is rejected. */
  public enum Reason {

    /** No valid trust chain is found for the issuer. */
    ISSUER_NOT_TRUSTED,

    /** The issuer policy does not accept the issuer for the trust mark type. */
    ISSUER_NOT_ACCEPTED,

    /** The signature, the times, the subject or the delegation fails. */
    INVALID,

    /** The status endpoint of the issuer says that the trust mark is not active. */
    NOT_ACTIVE,

    /** The status was required, but could not be obtained. */
    STATUS_UNAVAILABLE
  }

  /** The entity the trust mark is issued to. */
  private final EntityID subject;

  /** The trust mark type. */
  private final String trustMarkType;

  /** The issuer of the trust mark, or {@code null} if the trust mark cannot be read. */
  private final @Nullable EntityID issuer;

  /** Whether the trust mark was fetched from the issuer, rather than presented by the entity. */
  private final boolean fetched;

  /** Why the trust mark was rejected. */
  private final Reason reason;

  /** The message of the failure. */
  private final String message;

  /**
   * Constructor.
   *
   * @param time when the trust mark was rejected
   * @param subject the entity the trust mark is issued to
   * @param trustMarkType the trust mark type
   * @param issuer the issuer of the trust mark, or {@code null} if the trust mark cannot be read
   * @param fetched whether the trust mark was fetched from the issuer, rather than presented by the entity
   * @param reason why the trust mark was rejected
   * @param message the message of the failure
   */
  public TrustMarkRejectedEvent(final @NonNull Instant time, final @NonNull EntityID subject,
      final @NonNull String trustMarkType, final @Nullable EntityID issuer, final boolean fetched,
      final @NonNull Reason reason, final @NonNull String message) {
    super(time);
    this.subject = Objects.requireNonNull(subject, "subject must not be null");
    this.trustMarkType = Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    this.issuer = issuer;
    this.fetched = fetched;
    this.reason = Objects.requireNonNull(reason, "reason must not be null");
    this.message = Objects.requireNonNull(message, "message must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the entity the trust mark is issued to.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getSubject() {
    return this.subject;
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
   * Gets the issuer of the trust mark.
   *
   * @return the entity identifier, or {@code null} if the trust mark cannot be read
   */
  public @Nullable EntityID getIssuer() {
    return this.issuer;
  }

  /**
   * Tells whether the trust mark was fetched from the issuer, rather than presented by the entity.
   *
   * @return whether it was fetched
   */
  public boolean isFetched() {
    return this.fetched;
  }

  /**
   * Gets why the trust mark was rejected.
   *
   * @return the reason
   */
  public @NonNull Reason getReason() {
    return this.reason;
  }

  /**
   * Gets the message of the failure.
   *
   * @return the message
   */
  public @NonNull String getMessage() {
    return this.message;
  }

}
