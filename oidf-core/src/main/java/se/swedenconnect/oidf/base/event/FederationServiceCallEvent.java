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
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.FederationEndpoint;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Published by the federation client after every call to a federation service, with its outcome. The service is the
 * endpoint of an entity: the entity identifier is given when the client knows which entity publishes the endpoint,
 * which is the case when it was called with an entity identifier or an Entity Configuration.
 *
 * @author Martin Lindström
 */
public class FederationServiceCallEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_service_call";

  /** How a call went. */
  public enum Outcome {

    /** The service answered, also when it answered that it does not know the subject asked about. */
    SUCCESS,

    /** The service answered with an error status, or with a response that is empty or not valid. */
    ERROR_RESPONSE,

    /** The service could not be reached: a timeout or a connection error. */
    UNREACHABLE
  }

  /** The endpoint. */
  private final FederationEndpoint endpoint;

  /** The URL that was called. */
  private final URI uri;

  /** The entity that publishes the endpoint, or {@code null}. */
  private final @Nullable EntityID entityId;

  /** How the call went. */
  private final Outcome outcome;

  /** What went wrong, or {@code null}. */
  private final @Nullable FetchError error;

  /** How long the call took. */
  private final Duration duration;

  /**
   * Constructor.
   *
   * @param time when the call ended
   * @param endpoint the endpoint
   * @param uri the URL that was called
   * @param entityId the entity that publishes the endpoint, or {@code null} if it is not known
   * @param outcome how the call went
   * @param error what went wrong, or {@code null} if the call succeeded
   * @param duration how long the call took
   */
  public FederationServiceCallEvent(final @NonNull Instant time, final @NonNull FederationEndpoint endpoint,
      final @NonNull URI uri, final @Nullable EntityID entityId, final @NonNull Outcome outcome,
      final @Nullable FetchError error, final @NonNull Duration duration) {
    super(time);
    this.endpoint = Objects.requireNonNull(endpoint, "endpoint must not be null");
    this.uri = Objects.requireNonNull(uri, "uri must not be null");
    this.entityId = entityId;
    this.outcome = Objects.requireNonNull(outcome, "outcome must not be null");
    this.error = error;
    this.duration = Objects.requireNonNull(duration, "duration must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the endpoint.
   *
   * @return the endpoint
   */
  public @NonNull FederationEndpoint getEndpoint() {
    return this.endpoint;
  }

  /**
   * Gets the URL that was called, with any query parameters.
   *
   * @return the URL
   */
  public @NonNull URI getUri() {
    return this.uri;
  }

  /**
   * Gets the entity that publishes the endpoint.
   *
   * @return the entity identifier, or {@code null} if it is not known
   */
  public @Nullable EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Gets how the call went.
   *
   * @return the outcome
   */
  public @NonNull Outcome getOutcome() {
    return this.outcome;
  }

  /**
   * Gets what went wrong.
   *
   * @return the error, or {@code null} if the call succeeded
   */
  public @Nullable FetchError getError() {
    return this.error;
  }

  /**
   * Gets how long the call took, including the checks of the response.
   *
   * @return the duration
   */
  public @NonNull Duration getDuration() {
    return this.duration;
  }

  /**
   * Gives the name, the endpoint, the entity or URL, and the outcome.
   */
  @Override
  public @NonNull String toString() {
    return "%s[%s, %s, %s]".formatted(NAME, this.endpoint, this.entityId != null ? this.entityId : this.uri,
        this.outcome);
  }

}
