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
import java.time.Instant;
import java.util.Objects;

/**
 * Published by the federation client when a fetch or a refresh failed, and it gave a cached value instead.
 *
 * @author Martin Lindström
 */
public class StaleValueUsedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_stale_value_used";

  /** The endpoint. */
  private final FederationEndpoint endpoint;

  /** The URL that was called. */
  private final URI uri;

  /** The entity that publishes the endpoint, or {@code null}. */
  private final @Nullable EntityID entityId;

  /** What went wrong. */
  private final FetchError error;

  /** When the cached value was fetched, or {@code null}. */
  private final @Nullable Instant fetched;

  /**
   * Constructor.
   *
   * @param time when the cached value was given
   * @param endpoint the endpoint
   * @param uri the URL that was called
   * @param entityId the entity that publishes the endpoint, or {@code null} if it is not known
   * @param error what went wrong
   * @param fetched when the cached value was fetched, or {@code null} if it is not known
   */
  public StaleValueUsedEvent(final @NonNull Instant time, final @NonNull FederationEndpoint endpoint,
      final @NonNull URI uri, final @Nullable EntityID entityId, final @NonNull FetchError error,
      final @Nullable Instant fetched) {
    super(time);
    this.endpoint = Objects.requireNonNull(endpoint, "endpoint must not be null");
    this.uri = Objects.requireNonNull(uri, "uri must not be null");
    this.entityId = entityId;
    this.error = Objects.requireNonNull(error, "error must not be null");
    this.fetched = fetched;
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
   * Gets what went wrong.
   *
   * @return the error
   */
  public @NonNull FetchError getError() {
    return this.error;
  }

  /**
   * Gets when the cached value was fetched.
   *
   * @return the time, or {@code null} if it is not known
   */
  public @Nullable Instant getFetched() {
    return this.fetched;
  }

}
