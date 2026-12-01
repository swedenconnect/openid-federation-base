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
package se.swedenconnect.oidf.base.trust.registry;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.client.FederationClient;

import java.util.Objects;
import java.util.Set;

/**
 * A {@link PeerDiscovery} that lists the entities holding a trust mark of a type at the issuer's trust marked entities
 * listing endpoint (OpenID Federation 1.0, Section 8.5).
 *
 * @author Martin Lindström
 */
public class TrustMarkedPeerDiscovery implements PeerDiscovery {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(TrustMarkedPeerDiscovery.class);

  /** The federation client. */
  private final FederationClient client;

  /** The trust mark issuer. */
  private final EntityID issuer;

  /** The trust mark type. */
  private final String trustMarkType;

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param issuer the trust mark issuer
   * @param trustMarkType the trust mark type
   */
  public TrustMarkedPeerDiscovery(final @NonNull FederationClient client, final @NonNull EntityID issuer,
      final @NonNull String trustMarkType) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.issuer = Objects.requireNonNull(issuer, "issuer must not be null");
    this.trustMarkType = Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull PeerDiscoveryResult discover() {
    try {
      return new PeerDiscoveryResult(Set.copyOf(this.client.trustMarkedListing(this.issuer, this.trustMarkType, null)),
          true);
    }
    catch (final FederationFetchException e) {
      log.warn("The entities with a trust mark of type {} could not be listed at {}: {}", this.trustMarkType,
          this.issuer, e.getMessage());
      return new PeerDiscoveryResult(Set.of(), false);
    }
  }

}
