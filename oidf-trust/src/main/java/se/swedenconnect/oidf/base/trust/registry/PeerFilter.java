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
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Decides whether a peer is held by the {@link PeerRegistry}. A filter answers yes or no, with a reason for no.
 * Filters are combined with {@link #allOf(PeerFilter...)}, {@link #anyOf(PeerFilter...)} and
 * {@link #not(PeerFilter, String)}, so that any rule can be expressed, for example
 * {@code allOf(blockList(...), anyOf(allowList(...), trustMarks(...)))}.
 * <p>
 * Filters are applied when a federation peer is resolved, and again each time a peer is read, so that a stricter rule
 * takes effect at once. They see the peer's entity identifier, metadata, trust mark types and, for a federation peer,
 * its trust chain.
 * </p>
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface PeerFilter {

  /**
   * Checks a peer.
   *
   * @param peer the peer, valid or invalid
   * @param now the current time, which decides which trust marks have expired
   * @return {@code null} if the peer is accepted, or why it is rejected
   */
  @Nullable String check(final @NonNull PeerRecord<?> peer, final @NonNull Instant now);

  /**
   * Gives a filter that accepts every peer.
   *
   * @return the filter
   */
  static @NonNull PeerFilter acceptAll() {
    return (peer, now) -> null;
  }

  /**
   * Gives a filter that accepts a peer if all the given filters accept it. With no filters, every peer is accepted.
   *
   * @param filters the filters
   * @return the filter
   */
  static @NonNull PeerFilter allOf(final @NonNull PeerFilter... filters) {
    final List<PeerFilter> list = List.of(filters);
    return (peer, now) -> {
      for (final PeerFilter filter : list) {
        final String reason = filter.check(peer, now);
        if (reason != null) {
          return reason;
        }
      }
      return null;
    };
  }

  /**
   * Gives a filter that accepts a peer if at least one of the given filters accepts it. The reason for a rejection
   * lists the reasons of all filters. With no filters, every peer is rejected.
   *
   * @param filters the filters
   * @return the filter
   */
  static @NonNull PeerFilter anyOf(final @NonNull PeerFilter... filters) {
    final List<PeerFilter> list = List.of(filters);
    return (peer, now) -> {
      final List<String> reasons = new ArrayList<>();
      for (final PeerFilter filter : list) {
        final String reason = filter.check(peer, now);
        if (reason == null) {
          return null;
        }
        reasons.add(reason);
      }
      return reasons.isEmpty() ? "No filter accepts the peer" : String.join("; and ", reasons);
    };
  }

  /**
   * Gives a filter that accepts a peer if the given filter rejects it.
   *
   * @param filter the filter
   * @param reason the reason for a rejection, used when the given filter accepts the peer
   * @return the filter
   */
  static @NonNull PeerFilter not(final @NonNull PeerFilter filter, final @NonNull String reason) {
    Objects.requireNonNull(filter, "filter must not be null");
    Objects.requireNonNull(reason, "reason must not be null");
    return (peer, now) -> filter.check(peer, now) == null ? reason : null;
  }

  /**
   * Gives a filter that accepts the listed entities only.
   *
   * @param entityIds the entity identifiers
   * @return the filter
   */
  static @NonNull PeerFilter allowList(final @NonNull Collection<EntityID> entityIds) {
    final Set<EntityID> listed = Set.copyOf(entityIds);
    return (peer, now) -> listed.contains(peer.getEntityId()) ? null : "Not on the allow list";
  }

  /**
   * Gives a filter that rejects the listed entities.
   *
   * @param entityIds the entity identifiers
   * @return the filter
   */
  static @NonNull PeerFilter blockList(final @NonNull Collection<EntityID> entityIds) {
    final Set<EntityID> listed = Set.copyOf(entityIds);
    return (peer, now) -> listed.contains(peer.getEntityId()) ? "On the block list" : null;
  }

  /**
   * Gives a filter that accepts a peer holding the required trust mark types, given as groups: the peer must hold at
   * least one type of every group. {@code [[A, B], [C]]} means "A or B, and C". The types are those of
   * {@link PeerRecord#getTrustMarkTypes(Instant)}: assigned locally, or of verified trust marks that have not expired.
   *
   * @param groups the groups of trust mark types
   * @return the filter
   * @throws IllegalArgumentException if a group is empty
   */
  static @NonNull PeerFilter trustMarks(final @NonNull List<List<String>> groups) {
    final List<List<String>> required = groups.stream().map(List::copyOf).toList();
    if (required.stream().anyMatch(List::isEmpty)) {
      throw new IllegalArgumentException("A group of trust mark types must not be empty");
    }
    return (peer, now) -> {
      final Set<String> held = peer.getTrustMarkTypes(now);
      for (final List<String> group : required) {
        if (group.stream().noneMatch(held::contains)) {
          return "Holds none of the trust mark types " + group;
        }
      }
      return null;
    };
  }

  /**
   * Gives a filter that accepts a peer holding a trust mark type, see {@link #trustMarks(List)}.
   *
   * @param type the trust mark type
   * @return the filter
   */
  static @NonNull PeerFilter trustMark(final @NonNull String type) {
    return trustMarks(List.of(List.of(Objects.requireNonNull(type, "type must not be null"))));
  }

  /**
   * Gives a filter that accepts a federation peer whose trust chain passes through an entity: an Intermediate or the
   * Trust Anchor of the chain. A peer that is not a federation peer has no trust chain, and is rejected.
   *
   * @param entityId the entity identifier of the Intermediate or Trust Anchor
   * @return the filter
   */
  static @NonNull PeerFilter under(final @NonNull EntityID entityId) {
    Objects.requireNonNull(entityId, "entityId must not be null");
    return (peer, now) -> {
      final ResolvedEntity resolved = peer.getResolvedEntity();
      if (resolved == null) {
        return "Has no trust chain, so it is not under " + entityId;
      }
      final TrustChain chain = resolved.getTrustChain();
      return chain.getIntermediates().contains(entityId) || chain.getTrustAnchor().equals(entityId)
          ? null
          : "Not under " + entityId;
    };
  }

}
