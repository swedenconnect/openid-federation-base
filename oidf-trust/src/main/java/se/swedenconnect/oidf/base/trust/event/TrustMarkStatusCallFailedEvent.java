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
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.event.FederationEvent;

import java.time.Instant;
import java.util.Objects;

/**
 * Published by the trust mark collector when a call to the trust mark status endpoint of an issuer fails.
 *
 * @author Martin Lindström
 */
public class TrustMarkStatusCallFailedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_trust_mark_status_call_failed";

  /** The entity the trust mark is issued to. */
  private final EntityID subject;

  /** The trust mark type. */
  private final String trustMarkType;

  /** The issuer. */
  private final EntityID issuer;

  /** What went wrong. */
  private final FetchError error;

  /**
   * Constructor.
   *
   * @param time when the call failed
   * @param subject the entity the trust mark is issued to
   * @param trustMarkType the trust mark type
   * @param issuer the issuer
   * @param error what went wrong
   */
  public TrustMarkStatusCallFailedEvent(final @NonNull Instant time, final @NonNull EntityID subject,
      final @NonNull String trustMarkType, final @NonNull EntityID issuer, final @NonNull FetchError error) {
    super(time);
    this.subject = Objects.requireNonNull(subject, "subject must not be null");
    this.trustMarkType = Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    this.issuer = Objects.requireNonNull(issuer, "issuer must not be null");
    this.error = Objects.requireNonNull(error, "error must not be null");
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
   * Gets the issuer.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getIssuer() {
    return this.issuer;
  }

  /**
   * Gets what went wrong.
   *
   * @return the error
   */
  public @NonNull FetchError getError() {
    return this.error;
  }

}
