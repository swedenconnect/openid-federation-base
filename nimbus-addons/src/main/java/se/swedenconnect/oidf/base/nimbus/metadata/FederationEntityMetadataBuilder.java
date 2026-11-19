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
package se.swedenconnect.oidf.base.nimbus.metadata;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.oauth2.sdk.ParseException;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.List;

/**
 * Builder for federation entity metadata ({@code federation_entity}, OpenID Federation 1.0, Section 5.1.1). It builds
 * an {@link ExtendedFederationEntityMetadata}, since the corresponding class of the Nimbus SDK follows an earlier
 * draft of the specification.
 *
 * @author Martin Lindström
 */
public class FederationEntityMetadataBuilder
    extends AbstractMetadataBuilder<FederationEntityMetadataBuilder, ExtendedFederationEntityMetadata> {

  /** {@inheritDoc} */
  @Override
  protected @NonNull FederationEntityMetadataBuilder self() {
    return this;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull ExtendedFederationEntityMetadata build() {
    try {
      return ExtendedFederationEntityMetadata.parse(this.toMap());
    }
    catch (final ParseException e) {
      throw new IllegalStateException("Invalid federation entity metadata: " + e.getMessage(), e);
    }
  }

  /**
   * Sets {@code federation_fetch_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull FederationEntityMetadataBuilder federationFetchEndpoint(final @Nullable URI uri) {
    return this.parameter("federation_fetch_endpoint", toString(uri));
  }

  /**
   * Sets {@code federation_list_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull FederationEntityMetadataBuilder federationListEndpoint(final @Nullable URI uri) {
    return this.parameter("federation_list_endpoint", toString(uri));
  }

  /**
   * Sets {@code federation_resolve_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull FederationEntityMetadataBuilder federationResolveEndpoint(final @Nullable URI uri) {
    return this.parameter("federation_resolve_endpoint", toString(uri));
  }

  /**
   * Sets {@code federation_trust_mark_status_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull FederationEntityMetadataBuilder federationTrustMarkStatusEndpoint(final @Nullable URI uri) {
    return this.parameter("federation_trust_mark_status_endpoint", toString(uri));
  }

  /**
   * Sets {@code federation_trust_mark_list_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull FederationEntityMetadataBuilder federationTrustMarkListEndpoint(final @Nullable URI uri) {
    return this.parameter("federation_trust_mark_list_endpoint", toString(uri));
  }

  /**
   * Sets {@code federation_trust_mark_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull FederationEntityMetadataBuilder federationTrustMarkEndpoint(final @Nullable URI uri) {
    return this.parameter("federation_trust_mark_endpoint", toString(uri));
  }

  /**
   * Sets {@code federation_historical_keys_endpoint}.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull FederationEntityMetadataBuilder federationHistoricalKeysEndpoint(final @Nullable URI uri) {
    return this.parameter("federation_historical_keys_endpoint", toString(uri));
  }

  /**
   * Sets {@code endpoint_auth_signing_alg_values_supported}.
   *
   * @param algorithms the algorithms supported for authentication at the endpoints
   * @return this builder
   */
  public @NonNull FederationEntityMetadataBuilder endpointAuthSigningAlgValuesSupported(
      final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("endpoint_auth_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

}
