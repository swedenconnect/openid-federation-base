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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.SubordinateListingFilter;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * A {@link PeerDiscovery} that lists the subordinates of an entity at its subordinate listing endpoint (OpenID
 * Federation 1.0, Section 8.2), with the filters of the endpoint. It lists one level, or, with a depth, also the
 * subordinates of the Intermediates below, found with the {@code intermediate} filter. The limits on the number of
 * entities and of listing requests make the result incomplete when they are reached.
 *
 * @author Martin Lindström
 */
public class ListingPeerDiscovery implements PeerDiscovery {

  /** The default limit on the number of entities: 10,000. */
  public static final int DEFAULT_MAX_ENTITIES = 10_000;

  /** The default limit on the number of listing requests: 100. */
  public static final int DEFAULT_MAX_REQUESTS = 100;

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(ListingPeerDiscovery.class);

  /** The filter that lists the Intermediates. */
  private static final SubordinateListingFilter INTERMEDIATES =
      new SubordinateListingFilter(List.of(), null, null, true);

  /** The federation client. */
  private final FederationClient client;

  /** The entity whose subordinates are listed. */
  private final EntityID entityId;

  /** The filter. */
  private final SubordinateListingFilter filter;

  /** How many levels of Intermediates below the entity are listed too. */
  private final int maxDepth;

  /** The limit on the number of entities. */
  private final int maxEntities;

  /** The limit on the number of listing requests. */
  private final int maxRequests;

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param entityId the entity whose subordinates are listed, a Trust Anchor or an Intermediate
   * @param filter the filter of the listing, or {@code null} for none
   * @param maxDepth how many levels of Intermediates below the entity are listed too, or {@code null} for 0, which
   *     lists the entity's subordinates only
   * @param maxEntities the limit on the number of entities, or {@code null} for {@link #DEFAULT_MAX_ENTITIES}
   * @param maxRequests the limit on the number of listing requests, or {@code null} for
   *     {@link #DEFAULT_MAX_REQUESTS}
   * @throws IllegalArgumentException if a limit is out of range
   */
  public ListingPeerDiscovery(final @NonNull FederationClient client, final @NonNull EntityID entityId,
      final @Nullable SubordinateListingFilter filter, final @Nullable Integer maxDepth,
      final @Nullable Integer maxEntities, final @Nullable Integer maxRequests) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
    this.filter = filter != null ? filter : SubordinateListingFilter.NONE;
    this.maxDepth = maxDepth != null ? maxDepth : 0;
    this.maxEntities = maxEntities != null ? maxEntities : DEFAULT_MAX_ENTITIES;
    this.maxRequests = maxRequests != null ? maxRequests : DEFAULT_MAX_REQUESTS;
    if (this.maxDepth < 0 || this.maxEntities < 1 || this.maxRequests < 1) {
      throw new IllegalArgumentException("maxDepth must not be negative, and maxEntities and maxRequests must be "
          + "positive");
    }
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull PeerDiscoveryResult discover() {
    final Set<EntityID> found = new LinkedHashSet<>();
    final Set<EntityID> visited = new HashSet<>(Set.of(this.entityId));
    final Deque<Level> queue = new ArrayDeque<>(List.of(new Level(this.entityId, 0)));
    int requests = 0;
    boolean complete = true;
    while (!queue.isEmpty()) {
      final Level level = queue.poll();
      final boolean descend = level.depth() < this.maxDepth;
      if (requests + (descend ? 2 : 1) > this.maxRequests) {
        log.debug("The listing under {} stops at the limit of {} requests", this.entityId, this.maxRequests);
        complete = false;
        break;
      }
      try {
        requests++;
        for (final EntityID subordinate : this.client.subordinateListing(level.entityId(), this.filter)) {
          if (found.size() >= this.maxEntities && !found.contains(subordinate)) {
            log.debug("The listing under {} stops at the limit of {} entities", this.entityId, this.maxEntities);
            return new PeerDiscoveryResult(found, false);
          }
          found.add(subordinate);
        }
        if (descend) {
          requests++;
          for (final EntityID intermediate : this.client.subordinateListing(level.entityId(), INTERMEDIATES)) {
            if (visited.add(intermediate)) {
              queue.add(new Level(intermediate, level.depth() + 1));
            }
          }
        }
      }
      catch (final FederationFetchException e) {
        log.warn("The subordinates of {} could not be listed: {}", level.entityId(), e.getMessage());
        complete = false;
      }
    }
    return new PeerDiscoveryResult(found, complete);
  }

  /**
   * An entity to list, and its depth below the starting entity.
   *
   * @param entityId the entity
   * @param depth the depth
   */
  private record Level(@NonNull EntityID entityId, int depth) {
  }

}
