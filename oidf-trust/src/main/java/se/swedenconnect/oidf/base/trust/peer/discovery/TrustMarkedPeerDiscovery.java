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
package se.swedenconnect.oidf.base.trust.peer.discovery;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.client.FederationClient;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * A {@link PeerDiscovery} that lists the entities holding a trust mark of a type at the issuer's trust marked entities
 * listing endpoint (OpenID Federation 1.0, Section 8.5), optionally only those of an Entity Type.
 * <p>
 * The listing endpoint cannot filter on Entity Type, so when one is given, the Entity Configuration of each listed
 * entity is fetched, and the entity is kept if its metadata has the Entity Type. An Entity Configuration that cannot
 * be fetched makes the result incomplete.
 * </p>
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

  /** The Entity Type, or {@code null} for all. */
  private final @Nullable EntityType entityType;

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param issuer the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param entityType the Entity Type of the entities to find, or {@code null} for entities of all Entity Types
   */
  public TrustMarkedPeerDiscovery(final @NonNull FederationClient client, final @NonNull EntityID issuer,
      final @NonNull String trustMarkType, final @Nullable EntityType entityType) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.issuer = Objects.requireNonNull(issuer, "issuer must not be null");
    this.trustMarkType = Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    this.entityType = entityType;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull PeerDiscoveryResult discover() {
    final List<EntityID> listed;
    try {
      listed = this.client.trustMarkedListing(this.issuer, this.trustMarkType, null);
    }
    catch (final FederationFetchException e) {
      log.warn("The entities with a trust mark of type {} could not be listed at {}: {}", this.trustMarkType,
          this.issuer, e.getMessage());
      return new PeerDiscoveryResult(Set.of(), false);
    }
    if (this.entityType == null) {
      log.debug("{} lists {} entities with a trust mark of type {}", this.issuer, listed.size(), this.trustMarkType);
      return new PeerDiscoveryResult(Set.copyOf(listed), true);
    }
    final Set<EntityID> found = new LinkedHashSet<>();
    boolean complete = true;
    for (final EntityID entityId : listed) {
      try {
        if (this.client.entityConfiguration(entityId).getClaimsSet().getMetadata(this.entityType) != null) {
          found.add(entityId);
        }
      }
      catch (final FederationFetchException e) {
        log.warn("The Entity Configuration of {} could not be fetched, so its Entity Type is not known: {}", entityId,
            e.getMessage());
        complete = false;
      }
    }
    log.debug("{} lists {} entities with a trust mark of type {}, {} of them of the Entity Type {}{}", this.issuer,
        listed.size(), this.trustMarkType, found.size(), this.entityType,
        complete ? "" : ", some could not be checked");
    return new PeerDiscoveryResult(found, complete);
  }

}
