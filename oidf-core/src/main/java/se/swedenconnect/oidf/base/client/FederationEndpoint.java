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
package se.swedenconnect.oidf.base.client;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Map;
import java.util.Objects;

/**
 * The endpoints of a {@link FederationClient} and a {@link JwksFetcher}, used to set the cache mode per endpoint and to
 * find an endpoint in the federation entity metadata of an Entity Configuration.
 *
 * @author Martin Lindström
 */
public enum FederationEndpoint {

  /** The Entity Configuration at {@code /.well-known/openid-federation}, or at an {@code ec_location}. */
  ENTITY_CONFIGURATION(null),

  /** The fetch endpoint, giving Subordinate Statements. */
  FETCH("federation_fetch_endpoint"),

  /** The subordinate listing endpoint. */
  SUBORDINATE_LISTING("federation_list_endpoint"),

  /** The trust mark endpoint. */
  TRUST_MARK("federation_trust_mark_endpoint"),

  /** The trust marked entities listing endpoint. */
  TRUST_MARKED_LISTING("federation_trust_mark_list_endpoint"),

  /** The trust mark status endpoint. */
  TRUST_MARK_STATUS("federation_trust_mark_status_endpoint"),

  /** The resolve endpoint. */
  RESOLVE("federation_resolve_endpoint"),

  /** The historical keys endpoint. */
  HISTORICAL_KEYS("federation_historical_keys_endpoint"),

  /** A {@code jwks_uri} in the metadata of an Entity Type other than {@code federation_entity}. */
  JWKS_URI(null),

  /** A {@code signed_jwks_uri} in the metadata of an Entity Type other than {@code federation_entity}. */
  SIGNED_JWKS_URI(null),

  /** Metadata published as a JSON document outside the federation, for example a discovery document. */
  METADATA_URI(null);

  /** The entity type of the metadata holding the endpoints. */
  private static final String FEDERATION_ENTITY = "federation_entity";

  /** The name of the endpoint in the federation entity metadata, or {@code null} for one not published there. */
  private final @Nullable String metadataParameter;

  /**
   * Constructor.
   *
   * @param metadataParameter the name of the endpoint in the federation entity metadata, or {@code null}
   */
  FederationEndpoint(final @Nullable String metadataParameter) {
    this.metadataParameter = metadataParameter;
  }

  /**
   * Gives the name of the endpoint in the federation entity metadata (OpenID Federation 1.0, Section 5.1.1).
   *
   * @return the name, or {@code null} for the Entity Configuration and the JWK Set URLs, which are not published in
   *     federation entity metadata
   */
  public @Nullable String getMetadataParameter() {
    return this.metadataParameter;
  }

  /**
   * Gives the URL of this endpoint from the federation entity metadata of an Entity Configuration. The URL must use
   * the {@code https} scheme, have a host and have no fragment.
   * <p>
   * The Entity Configuration is used as it is given. If it has not been validated, the endpoint can be anything the
   * entity, or anyone who could change the statement on its way, chose; the response must then be validated through a
   * trust chain before it is trusted.
   * </p>
   *
   * @param entityConfiguration the Entity Configuration of the entity that publishes the endpoint
   * @return the URL of the endpoint
   * @throws FederationFetchException with {@link FetchError.Type#NO_ENDPOINT} if the entity publishes no usable
   *     endpoint
   * @throws IllegalStateException for {@link #ENTITY_CONFIGURATION}, {@link #JWKS_URI} and {@link #SIGNED_JWKS_URI},
   *     which are not published in federation entity metadata
   */
  public @NonNull URI getEndpointUri(final @NonNull EntityConfigurationJwt entityConfiguration)
      throws FederationFetchException {
    Objects.requireNonNull(entityConfiguration, "entityConfiguration must not be null");
    if (this.metadataParameter == null) {
      throw new IllegalStateException("%s is not an endpoint in federation entity metadata".formatted(this));
    }
    final Map<String, Object> metadata = entityConfiguration.getClaimsSet().getMetadata(FEDERATION_ENTITY);
    final Object value = metadata != null ? metadata.get(this.metadataParameter) : null;
    if (value == null) {
      throw new FederationFetchException(FetchError.noEndpoint("%s publishes no %s"
          .formatted(entityConfiguration.getSubject(), this.metadataParameter)));
    }
    final String message = "%s publishes an invalid %s: %s"
        .formatted(entityConfiguration.getSubject(), this.metadataParameter, value);
    if (!(value instanceof final String uriValue)) {
      throw new FederationFetchException(FetchError.noEndpoint(message));
    }
    final URI uri;
    try {
      uri = new URI(uriValue);
    }
    catch (final URISyntaxException e) {
      throw new FederationFetchException(FetchError.noEndpoint(message), e);
    }
    if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getRawFragment() != null) {
      throw new FederationFetchException(FetchError.noEndpoint(message));
    }
    return uri;
  }

}
