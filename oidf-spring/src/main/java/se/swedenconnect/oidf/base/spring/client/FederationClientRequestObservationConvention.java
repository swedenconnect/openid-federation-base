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
package se.swedenconnect.oidf.base.spring.client;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import io.micrometer.common.KeyValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.http.client.observation.ClientHttpObservationDocumentation;
import org.springframework.http.client.observation.ClientRequestObservationContext;
import org.springframework.http.client.observation.ClientRequestObservationConvention;
import org.springframework.http.client.observation.DefaultClientRequestObservationConvention;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.metrics.EntityTagPolicy;

/**
 * The observation convention of the federation client's {@code RestClient}, which keeps the number of time series of
 * {@code http.client.requests} bounded.
 * <p>
 * Spring's default convention tags each request with the host of the URL as {@code client.name}, which gives one time
 * series per host, too many in a large federation. This convention sets {@code client.name} to the entity identifier
 * for the calls that the {@link EntityTagPolicy} tags, and to {@value #CLIENT_NAME} for all others. The endpoint and
 * the entity are read from the request attributes {@value #ENDPOINT_ATTRIBUTE} and {@value #ENTITY_ATTRIBUTE}, which
 * {@link RestClientFederationClient} sets on every request. A request without them gets {@value #CLIENT_NAME}.
 * </p>
 * <p>
 * The other tags are those of {@link DefaultClientRequestObservationConvention}. An application that wants the host
 * as {@code client.name} gives {@link DefaultClientRequestObservationConvention} to
 * {@link RestClientFederationClient.Builder#observationConvention(ClientRequestObservationConvention)} instead.
 * </p>
 *
 * @author Martin Lindström
 */
public class FederationClientRequestObservationConvention extends DefaultClientRequestObservationConvention {

  /** The {@code client.name} of the calls that are not tagged with the entity. */
  public static final String CLIENT_NAME = "oidf-federation-entity";

  /** The request attribute that holds the {@link FederationEndpoint} of a call. */
  public static final String ENDPOINT_ATTRIBUTE = "se.swedenconnect.oidf.base.endpoint";

  /** The request attribute that holds the {@link EntityID} of the entity that publishes the endpoint. */
  public static final String ENTITY_ATTRIBUTE = "se.swedenconnect.oidf.base.entity";

  /** The default name of the observations. */
  private static final String DEFAULT_NAME = "http.client.requests";

  /** Decides which calls are tagged with the entity. */
  private final EntityTagPolicy entityTagPolicy;

  /**
   * Constructor for observations with the default name, {@code http.client.requests}.
   *
   * @param entityTagPolicy which calls are tagged with the entity, or {@code null} for
   *     {@link EntityTagPolicy#defaults()}
   */
  public FederationClientRequestObservationConvention(final @Nullable EntityTagPolicy entityTagPolicy) {
    this(entityTagPolicy, null);
  }

  /**
   * Constructor.
   *
   * @param entityTagPolicy which calls are tagged with the entity, or {@code null} for
   *     {@link EntityTagPolicy#defaults()}
   * @param name the name of the observations, for example the one an application has configured for its other HTTP
   *     clients, or {@code null} for {@code http.client.requests}
   */
  public FederationClientRequestObservationConvention(final @Nullable EntityTagPolicy entityTagPolicy,
      final @Nullable String name) {
    super(name != null ? name : DEFAULT_NAME);
    this.entityTagPolicy = entityTagPolicy != null ? entityTagPolicy : EntityTagPolicy.defaults();
  }

  /**
   * Gives {@code client.name}, which is the entity identifier for a call that the policy tags, and
   * {@value #CLIENT_NAME} otherwise.
   *
   * @param context the observation context
   * @return the key value
   */
  @Override
  protected @NonNull KeyValue clientName(final @NonNull ClientRequestObservationContext context) {
    final ClientHttpRequest request = context.getCarrier();
    String name = null;
    if (request != null
        && request.getAttributes().get(ENDPOINT_ATTRIBUTE) instanceof final FederationEndpoint endpoint) {
      final EntityID entityId = request.getAttributes().get(ENTITY_ATTRIBUTE) instanceof final EntityID entity
          ? entity
          : null;
      name = this.entityTagPolicy.tagOf(endpoint, entityId);
    }
    return KeyValue.of(ClientHttpObservationDocumentation.LowCardinalityKeyNames.CLIENT_NAME,
        name != null ? name : CLIENT_NAME);
  }
}
