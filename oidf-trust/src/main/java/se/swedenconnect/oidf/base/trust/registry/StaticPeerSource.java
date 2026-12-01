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
import org.jspecify.annotations.Nullable;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A {@link PeerSource} of configured peers, for example peers that are not part of the federation, or that the
 * application wants to give fixed metadata. The peers are given as records made with
 * {@link PeerRecord#valid(EntityID, String, se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata,
 * java.util.Set, Object)}, and are checked once by the validator, if one is given, when the source is created.
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public class StaticPeerSource<D> implements PeerSource<D> {

  /** The name of the source. */
  private final String name;

  /** The peers. */
  private final Map<EntityID, PeerRecord<D>> peers;

  /**
   * Constructor.
   *
   * @param name the name of the source, which the records must carry as their source
   * @param peers the peers
   * @param validator the application's check of a peer, or {@code null} to keep the records as given
   * @throws IllegalArgumentException if a record has another source name, is not valid or invalid, or a peer is
   *     given twice
   */
  public StaticPeerSource(final @NonNull String name, final @NonNull Collection<PeerRecord<D>> peers,
      final @Nullable PeerValidator<D> validator) {
    this.name = Objects.requireNonNull(name, "name must not be null");
    final Map<EntityID, PeerRecord<D>> map = new LinkedHashMap<>();
    for (final PeerRecord<D> peer : Objects.requireNonNull(peers, "peers must not be null")) {
      if (!name.equals(peer.getSource())) {
        throw new IllegalArgumentException("The record of %s has the source '%s', not '%s'"
            .formatted(peer.getEntityId(), peer.getSource(), name));
      }
      if (peer.getState() != PeerState.VALID && peer.getState() != PeerState.INVALID) {
        throw new IllegalArgumentException("The record of %s must be valid or invalid".formatted(peer.getEntityId()));
      }
      if (map.put(peer.getEntityId(), validator != null ? validate(peer, validator) : peer) != null) {
        throw new IllegalArgumentException("%s is given twice".formatted(peer.getEntityId()));
      }
    }
    this.peers = map;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return this.name;
  }

  /** {@inheritDoc} */
  @Override
  public @Nullable PeerRecord<D> get(final @NonNull EntityID entityId) {
    return this.peers.get(Objects.requireNonNull(entityId, "entityId must not be null"));
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull Collection<PeerRecord<D>> getAll() {
    return List.copyOf(this.peers.values());
  }

  /**
   * Runs the validator on a configured peer.
   *
   * @param peer the peer
   * @param validator the validator
   * @param <D> the type of the application's data
   * @return the checked record
   */
  private static <D> @NonNull PeerRecord<D> validate(final @NonNull PeerRecord<D> peer,
      final @NonNull PeerValidator<D> validator) {
    final PeerValidation<D> result = Objects.requireNonNull(validator.validate(peer, null),
        "The validator returned null");
    final var metadata = Objects.requireNonNull(peer.getMetadata());
    return result.valid()
        ? PeerRecord.valid(peer.getEntityId(), peer.getSource(), metadata, peer.getAssignedTrustMarkTypes(),
            result.data())
        : PeerRecord.invalid(peer.getEntityId(), peer.getSource(), metadata, peer.getAssignedTrustMarkTypes(),
            Objects.requireNonNull(result.reason()), result.data());
  }

}
