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
import se.swedenconnect.oidf.base.event.FederationEvent;

import java.time.Instant;
import java.util.Objects;

/**
 * Published by the federation resolver client when it rejects a resolve response.
 *
 * @author Martin Lindström
 */
public class ResolveResponseRejectedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_resolve_response_rejected";

  /** Why a resolve response is rejected. */
  public enum Reason {

    /** {@code iss} is not the resolver. */
    ISSUER,

    /** {@code sub} is not the subject asked about. */
    SUBJECT,

    /** It is signed with a key that is not the resolver's, even after looking for new keys. */
    UNKNOWN_KEY,

    /** The signature or the times fail. */
    INVALID
  }

  /** The resolver. */
  private final EntityID resolver;

  /** The subject asked about. */
  private final EntityID subject;

  /** The Trust Anchor asked for. */
  private final EntityID trustAnchor;

  /** Why the response was rejected. */
  private final Reason reason;

  /** The message of the failure. */
  private final String message;

  /** The error code. */
  private final String errorCode;

  /**
   * Constructor.
   *
   * @param time when the response was rejected
   * @param resolver the resolver
   * @param subject the subject asked about
   * @param trustAnchor the Trust Anchor asked for
   * @param reason why the response was rejected
   * @param message the message of the failure
   * @param errorCode the error code of the failure, see {@link se.swedenconnect.oidf.base.trust.TrustErrorCodes}
   */
  public ResolveResponseRejectedEvent(final @NonNull Instant time, final @NonNull EntityID resolver,
      final @NonNull EntityID subject, final @NonNull EntityID trustAnchor, final @NonNull Reason reason,
      final @NonNull String message, final @NonNull String errorCode) {
    super(time);
    this.resolver = Objects.requireNonNull(resolver, "resolver must not be null");
    this.subject = Objects.requireNonNull(subject, "subject must not be null");
    this.trustAnchor = Objects.requireNonNull(trustAnchor, "trustAnchor must not be null");
    this.reason = Objects.requireNonNull(reason, "reason must not be null");
    this.message = Objects.requireNonNull(message, "message must not be null");
    this.errorCode = Objects.requireNonNull(errorCode, "errorCode must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the resolver.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getResolver() {
    return this.resolver;
  }

  /**
   * Gets the subject asked about.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getSubject() {
    return this.subject;
  }

  /**
   * Gets the Trust Anchor asked for.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getTrustAnchor() {
    return this.trustAnchor;
  }

  /**
   * Gets why the response was rejected.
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

  /**
   * Gets the error code of the failure, see {@link se.swedenconnect.oidf.base.trust.TrustErrorCodes}.
   *
   * @return the error code
   */
  public @NonNull String getErrorCode() {
    return this.errorCode;
  }

}
