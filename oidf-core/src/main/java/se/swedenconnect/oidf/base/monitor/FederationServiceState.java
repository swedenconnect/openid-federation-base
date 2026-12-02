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
package se.swedenconnect.oidf.base.monitor;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent.Outcome;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * What the calls to one federation service have shown: the latest call, the most recent failure and the number of
 * failed calls since the latest successful one, so that a failure is not hidden by a later success.
 * <p>
 * A service is an endpoint of an entity, identified by the endpoint and the entity identifier, or by the URL of the
 * endpoint, without its query, when the entity is not known.
 * </p>
 *
 * @author Martin Lindström
 */
public final class FederationServiceState {

  /** The endpoint. */
  private final FederationEndpoint endpoint;

  /** The entity identifier, or the URL of the endpoint. */
  private final String service;

  /** How the latest call went. */
  private final Outcome latestOutcome;

  /** When the latest call was made. */
  private final Instant latestCall;

  /** How long the latest call took. */
  private final Duration latestDuration;

  /** When the most recent failed call was made, or {@code null}. */
  private final @Nullable Instant lastFailure;

  /** How the most recent failed call went, or {@code null}. */
  private final @Nullable Outcome lastFailureOutcome;

  /** What went wrong in the most recent failed call, or {@code null}. */
  private final @Nullable FetchError lastFailureError;

  /** The number of failed calls since the latest successful one. */
  private final int failuresSinceSuccess;

  /**
   * Constructor.
   *
   * @param endpoint the endpoint
   * @param service the entity identifier, or the URL of the endpoint without its query
   * @param latestOutcome how the latest call went
   * @param latestCall when the latest call was made
   * @param latestDuration how long the latest call took
   * @param lastFailure when the most recent failed call was made, or {@code null} if no call has failed
   * @param lastFailureOutcome how the most recent failed call went, or {@code null}
   * @param lastFailureError what went wrong in the most recent failed call, or {@code null}
   * @param failuresSinceSuccess the number of failed calls since the latest successful one
   * @throws IllegalArgumentException if the number of failures is negative
   */
  public FederationServiceState(final @NonNull FederationEndpoint endpoint, final @NonNull String service,
      final @NonNull Outcome latestOutcome, final @NonNull Instant latestCall, final @NonNull Duration latestDuration,
      final @Nullable Instant lastFailure, final @Nullable Outcome lastFailureOutcome,
      final @Nullable FetchError lastFailureError, final int failuresSinceSuccess) {
    this.endpoint = Objects.requireNonNull(endpoint, "endpoint must not be null");
    this.service = Objects.requireNonNull(service, "service must not be null");
    this.latestOutcome = Objects.requireNonNull(latestOutcome, "latestOutcome must not be null");
    this.latestCall = Objects.requireNonNull(latestCall, "latestCall must not be null");
    this.latestDuration = Objects.requireNonNull(latestDuration, "latestDuration must not be null");
    this.lastFailure = lastFailure;
    this.lastFailureOutcome = lastFailureOutcome;
    this.lastFailureError = lastFailureError;
    if (failuresSinceSuccess < 0) {
      throw new IllegalArgumentException("failuresSinceSuccess must not be negative");
    }
    this.failuresSinceSuccess = failuresSinceSuccess;
  }

  /**
   * Gives the state after a call.
   *
   * @param previous the state before, or {@code null} if the service has not been called
   * @param event the call
   * @return the new state
   */
  public static @NonNull FederationServiceState after(final @Nullable FederationServiceState previous,
      final @NonNull FederationServiceCallEvent event) {
    final boolean failed = event.getOutcome() != Outcome.SUCCESS;
    return new FederationServiceState(event.getEndpoint(), serviceOf(event), event.getOutcome(), event.getTime(),
        event.getDuration(),
        failed ? event.getTime() : previous != null ? previous.lastFailure : null,
        failed ? event.getOutcome() : previous != null ? previous.lastFailureOutcome : null,
        failed ? event.getError() : previous != null ? previous.lastFailureError : null,
        failed ? (previous != null ? previous.failuresSinceSuccess : 0) + 1 : 0);
  }

  /**
   * Gives the key that a store keeps the state of the service of a call under: the endpoint and the service.
   *
   * @param event the call
   * @return the key
   */
  public static @NonNull String keyOf(final @NonNull FederationServiceCallEvent event) {
    return event.getEndpoint().name() + " " + serviceOf(event);
  }

  /**
   * Gives the service of a call: the entity identifier, or the URL without its query when the entity is not known.
   *
   * @param event the call
   * @return the service
   */
  private static @NonNull String serviceOf(final @NonNull FederationServiceCallEvent event) {
    if (event.getEntityId() != null) {
      return event.getEntityId().getValue();
    }
    final URI uri = event.getUri();
    try {
      return new URI(uri.getScheme(), uri.getAuthority(), uri.getPath(), null, null).toString();
    }
    catch (final URISyntaxException e) {
      return uri.toString();
    }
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
   * Gets the service: the entity identifier, or the URL of the endpoint without its query when the entity is not
   * known.
   *
   * @return the service
   */
  public @NonNull String getService() {
    return this.service;
  }

  /**
   * Gets how the latest call went.
   *
   * @return the outcome
   */
  public @NonNull Outcome getLatestOutcome() {
    return this.latestOutcome;
  }

  /**
   * Gets when the latest call was made.
   *
   * @return the time
   */
  public @NonNull Instant getLatestCall() {
    return this.latestCall;
  }

  /**
   * Gets how long the latest call took.
   *
   * @return the duration
   */
  public @NonNull Duration getLatestDuration() {
    return this.latestDuration;
  }

  /**
   * Gets when the most recent failed call was made.
   *
   * @return the time, or {@code null} if no call has failed
   */
  public @Nullable Instant getLastFailure() {
    return this.lastFailure;
  }

  /**
   * Gets how the most recent failed call went.
   *
   * @return the outcome, or {@code null} if no call has failed
   */
  public @Nullable Outcome getLastFailureOutcome() {
    return this.lastFailureOutcome;
  }

  /**
   * Gets what went wrong in the most recent failed call.
   *
   * @return the error, or {@code null} if no call has failed
   */
  public @Nullable FetchError getLastFailureError() {
    return this.lastFailureError;
  }

  /**
   * Gets the number of failed calls since the latest successful one.
   *
   * @return the number
   */
  public int getFailuresSinceSuccess() {
    return this.failuresSinceSuccess;
  }

  /**
   * Tells whether the latest call failed.
   *
   * @return whether the service is failing
   */
  public boolean isFailing() {
    return this.latestOutcome != Outcome.SUCCESS;
  }

  /**
   * Gives the endpoint, the service, the latest outcome and the number of failures since the latest success.
   */
  @Override
  public @NonNull String toString() {
    return "FederationServiceState[%s %s, %s, %d failures since success]".formatted(this.endpoint, this.service,
        this.latestOutcome, this.failuresSinceSuccess);
  }

}
