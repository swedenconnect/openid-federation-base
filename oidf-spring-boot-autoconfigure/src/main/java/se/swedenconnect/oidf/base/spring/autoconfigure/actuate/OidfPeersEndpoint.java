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
package se.swedenconnect.oidf.base.spring.autoconfigure.actuate;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.actuate.endpoint.InvalidEndpointRequestException;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.actuate.endpoint.annotation.WriteOperation;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationContextManager;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.oidf.base.trust.peer.PeerRegistry;
import se.swedenconnect.oidf.base.trust.peer.PeerRegistryException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The {@value #ID} endpoint, which lists the peers of the peer registries and looks one up, and resolves a peer again
 * on request. A peer is given by its entity identifier as the query parameter {@code entityId}, for example
 * {@code /actuator/oidf-peers/ops?entityId=https://op.example.com}.
 *
 * @author Martin Lindström
 */
@Endpoint(id = OidfPeersEndpoint.ID)
public class OidfPeersEndpoint {

  /** The identifier of the endpoint. */
  public static final String ID = "oidf-peers";

  /** The context manager, which holds the registries. */
  private final FederationContextManager manager;

  /**
   * Constructor.
   *
   * @param manager the context manager, which holds the registries
   */
  public OidfPeersEndpoint(final @NonNull FederationContextManager manager) {
    this.manager = Objects.requireNonNull(manager, "manager must not be null");
  }

  /**
   * Lists the peers of all registries.
   *
   * @return the peers by registry and entity identifier
   */
  @ReadOperation
  public @NonNull Map<String, Object> registries() {
    final Map<String, Object> registries = new LinkedHashMap<>();
    this.manager.getPeerRegistries().forEach((name, registry) -> registries.put(name, peers(registry)));
    return registries;
  }

  /**
   * Lists the peers of a registry, or gives one of its peers. Only the peers that the registry holds are given; a peer
   * that is not held is not resolved.
   *
   * @param registry the name of the registry
   * @param entityId the entity identifier of a peer, or {@code null} for all peers
   * @return the peers by entity identifier, or the peer; {@code null} if the registry or the peer is not known
   * @throws InvalidEndpointRequestException if the entity identifier is not valid
   */
  @ReadOperation
  public @Nullable Map<String, Object> registry(final @Selector @NonNull String registry,
      final @Nullable String entityId) throws InvalidEndpointRequestException {
    final PeerRegistry peerRegistry = this.manager.getPeerRegistry(registry);
    if (peerRegistry == null) {
      return null;
    }
    if (entityId == null) {
      return peers(peerRegistry);
    }
    final EntityID id = entityId(entityId);
    return peerRegistry.getAll().stream()
        .filter(peer -> peer.getEntityId().equals(id))
        .findFirst()
        .map(OidfPeersEndpoint::peer)
        .orElse(null);
  }

  /**
   * Resolves a peer of a registry again, and stores the result.
   *
   * @param registry the name of the registry
   * @param entityId the entity identifier of the peer
   * @return the peer as resolved, or the error; {@code null} if the registry is not known
   * @throws InvalidEndpointRequestException if the entity identifier is not valid
   */
  @WriteOperation
  public @Nullable Map<String, Object> refresh(final @Selector @NonNull String registry,
      final @NonNull String entityId) throws InvalidEndpointRequestException {
    final PeerRegistry peerRegistry = this.manager.getPeerRegistry(registry);
    if (peerRegistry == null) {
      return null;
    }
    try {
      return peer(peerRegistry.resolve(entityId(entityId), null));
    }
    catch (final PeerRegistryException e) {
      return error(entityId, e);
    }
  }

  /**
   * Gives the peers of a registry.
   *
   * @param registry the registry
   * @return the peers by entity identifier
   */
  private static @NonNull Map<String, Object> peers(final @NonNull PeerRegistry registry) {
    final Map<String, Object> peers = new LinkedHashMap<>();
    registry.getAll().forEach(peer -> peers.put(peer.getEntityId().getValue(), peer(peer)));
    return peers;
  }

  /**
   * Gives a peer.
   *
   * @param peer the peer
   * @return the peer's state, source, reason, expiry and trust mark types
   */
  private static @NonNull Map<String, Object> peer(final @NonNull PeerRecord peer) {
    final Map<String, Object> details = new LinkedHashMap<>();
    details.put("entity-id", peer.getEntityId().getValue());
    details.put("state", Details.name(peer.getState()));
    details.put("source", peer.getSource());
    Details.putIfSet(details, "reason", peer.getReason());
    Details.putIfSet(details, "expires-at", Details.time(peer.getExpirationTime()));
    if (peer.isRetained()) {
      details.put("retained", true);
    }
    if (!peer.getTrustMarkTypes().isEmpty()) {
      details.put("trust-mark-types", peer.getTrustMarkTypes());
    }
    return details;
  }

  /**
   * Gives an error of the registry.
   *
   * @param entityId the entity identifier
   * @param error the error
   * @return the error
   */
  private static @NonNull Map<String, Object> error(final @NonNull String entityId,
      final @NonNull PeerRegistryException error) {
    final Map<String, Object> details = new LinkedHashMap<>();
    details.put("entity-id", entityId);
    details.put("error", String.valueOf(error.getMessage()));
    return details;
  }

  /**
   * Parses an entity identifier.
   *
   * @param value the value
   * @return the entity identifier
   * @throws InvalidEndpointRequestException if the value is not a valid entity identifier
   */
  private static @NonNull EntityID entityId(final @NonNull String value) throws InvalidEndpointRequestException {
    try {
      return EntityIdentifierUtils.parse(value);
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new InvalidEndpointRequestException(e.getMessage(), "Invalid entity identifier");
    }
  }

}
