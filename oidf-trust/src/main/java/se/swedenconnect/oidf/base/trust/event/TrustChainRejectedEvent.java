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
 * Published by the trust chain validator when a trust chain is not valid. A rejected chain is followed by a
 * {@link NoTrustChainEvent} for the subject if no other chain is valid.
 *
 * @author Martin Lindström
 */
public class TrustChainRejectedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_trust_chain_rejected";

  /** Why a chain is rejected. */
  public enum Reason {

    /** The chain ends at an entity that is not trusted. */
    UNTRUSTED_TRUST_ANCHOR,

    /** The claims of a statement break a rule that parsing does not check, for example an empty {@code crit}. */
    SYNTAX,

    /** A statement is issued in the future or has expired. */
    TIME,

    /** A signature that fails. */
    SIGNATURE,

    /** A critical claim that is not understood. */
    CRITICAL_CLAIM,

    /** A {@code constraints} claim that the chain breaks. */
    CONSTRAINTS,

    /** A validation step that the application added itself. */
    OTHER
  }

  /** The subject of the chain. */
  private final EntityID subject;

  /** The Trust Anchor of the chain. */
  private final EntityID trustAnchor;

  /** The name of the trust context the chain was validated in. */
  private final String context;

  /** Why the chain was rejected. */
  private final Reason reason;

  /** The message of the failure. */
  private final String message;

  /**
   * Constructor.
   *
   * @param time when the chain was rejected
   * @param subject the subject of the chain
   * @param trustAnchor the Trust Anchor of the chain
   * @param context the name of the trust context the chain was validated in
   * @param reason why the chain was rejected
   * @param message the message of the failure
   */
  public TrustChainRejectedEvent(final @NonNull Instant time, final @NonNull EntityID subject,
      final @NonNull EntityID trustAnchor, final @NonNull String context, final @NonNull Reason reason,
      final @NonNull String message) {
    super(time);
    this.subject = Objects.requireNonNull(subject, "subject must not be null");
    this.trustAnchor = Objects.requireNonNull(trustAnchor, "trustAnchor must not be null");
    this.context = Objects.requireNonNull(context, "context must not be null");
    this.reason = Objects.requireNonNull(reason, "reason must not be null");
    this.message = Objects.requireNonNull(message, "message must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the subject of the chain.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getSubject() {
    return this.subject;
  }

  /**
   * Gets the Trust Anchor of the chain.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getTrustAnchor() {
    return this.trustAnchor;
  }

  /**
   * Gets the name of the trust context the chain was validated in.
   *
   * @return the name
   */
  public @NonNull String getContext() {
    return this.context;
  }

  /**
   * Gets why the chain was rejected.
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
