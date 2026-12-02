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

import com.nimbusds.jose.util.JSONObjectUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent.Outcome;

import java.net.URI;
import java.net.URISyntaxException;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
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

  /** The JSON member names. */
  private static final String ENDPOINT = "endpoint";
  private static final String SERVICE = "service";
  private static final String LATEST_OUTCOME = "latest_outcome";
  private static final String LATEST_CALL = "latest_call";
  private static final String LATEST_DURATION = "latest_duration_ms";
  private static final String LAST_FAILURE = "last_failure";
  private static final String LAST_FAILURE_OUTCOME = "last_failure_outcome";
  private static final String LAST_FAILURE_ERROR = "last_failure_error";
  private static final String FAILURES_SINCE_SUCCESS = "failures_since_success";
  private static final String ERROR_TYPE = "type";
  private static final String ERROR_HTTP_STATUS = "http_status";
  private static final String ERROR_CODE = "error_code";
  private static final String ERROR_MESSAGE = "message";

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
   * Writes the state as JSON, for a store that keeps strings. Read it back with {@link #parse(String)}.
   *
   * @return the JSON
   */
  public @NonNull String toJson() {
    final Map<String, Object> json = new LinkedHashMap<>();
    json.put(ENDPOINT, this.endpoint.name());
    json.put(SERVICE, this.service);
    json.put(LATEST_OUTCOME, this.latestOutcome.name());
    json.put(LATEST_CALL, this.latestCall.toEpochMilli());
    json.put(LATEST_DURATION, this.latestDuration.toMillis());
    if (this.lastFailure != null) {
      json.put(LAST_FAILURE, this.lastFailure.toEpochMilli());
    }
    if (this.lastFailureOutcome != null) {
      json.put(LAST_FAILURE_OUTCOME, this.lastFailureOutcome.name());
    }
    if (this.lastFailureError != null) {
      final Map<String, Object> error = new LinkedHashMap<>();
      error.put(ERROR_TYPE, this.lastFailureError.type().name());
      if (this.lastFailureError.httpStatus() != null) {
        error.put(ERROR_HTTP_STATUS, this.lastFailureError.httpStatus());
      }
      if (this.lastFailureError.errorCode() != null) {
        error.put(ERROR_CODE, this.lastFailureError.errorCode());
      }
      error.put(ERROR_MESSAGE, this.lastFailureError.message());
      json.put(LAST_FAILURE_ERROR, error);
    }
    json.put(FAILURES_SINCE_SUCCESS, this.failuresSinceSuccess);
    return JSONObjectUtils.toJSONString(json);
  }

  /**
   * Reads a state written by {@link #toJson()}.
   *
   * @param json the JSON
   * @return the state
   * @throws ParseException if the JSON is not a state
   */
  public static @NonNull FederationServiceState parse(final @NonNull String json) throws ParseException {
    final Map<String, Object> object = JSONObjectUtils.parse(Objects.requireNonNull(json, "json must not be null"));
    try {
      final Map<String, Object> error = JSONObjectUtils.getJSONObject(object, LAST_FAILURE_ERROR);
      final String failureOutcome = JSONObjectUtils.getString(object, LAST_FAILURE_OUTCOME);
      return new FederationServiceState(
          FederationEndpoint.valueOf(required(JSONObjectUtils.getString(object, ENDPOINT), ENDPOINT)),
          required(JSONObjectUtils.getString(object, SERVICE), SERVICE),
          Outcome.valueOf(required(JSONObjectUtils.getString(object, LATEST_OUTCOME), LATEST_OUTCOME)),
          Instant.ofEpochMilli(JSONObjectUtils.getLong(object, LATEST_CALL)),
          Duration.ofMillis(JSONObjectUtils.getLong(object, LATEST_DURATION)),
          object.get(LAST_FAILURE) != null ? Instant.ofEpochMilli(JSONObjectUtils.getLong(object, LAST_FAILURE)) : null,
          failureOutcome != null ? Outcome.valueOf(failureOutcome) : null,
          error != null ? errorOf(error) : null,
          JSONObjectUtils.getInt(object, FAILURES_SINCE_SUCCESS));
    }
    catch (final IllegalArgumentException e) {
      throw new ParseException("Invalid federation service state: " + e.getMessage(), 0);
    }
  }

  /**
   * Reads a fetch error.
   *
   * @param json the JSON object of the error
   * @return the error
   * @throws ParseException if the object is not an error
   */
  private static @NonNull FetchError errorOf(final @NonNull Map<String, Object> json) throws ParseException {
    return new FetchError(FetchError.Type.valueOf(required(JSONObjectUtils.getString(json, ERROR_TYPE), ERROR_TYPE)),
        json.get(ERROR_HTTP_STATUS) != null ? JSONObjectUtils.getInt(json, ERROR_HTTP_STATUS) : null,
        JSONObjectUtils.getString(json, ERROR_CODE), required(JSONObjectUtils.getString(json, ERROR_MESSAGE),
        ERROR_MESSAGE));
  }

  /**
   * Checks that a required member is present.
   *
   * @param value the value
   * @param name the member name
   * @return the value
   * @throws ParseException if the value is missing
   */
  private static @NonNull String required(final @Nullable String value, final @NonNull String name)
      throws ParseException {
    if (value == null) {
      throw new ParseException("Missing " + name, 0);
    }
    return value;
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
