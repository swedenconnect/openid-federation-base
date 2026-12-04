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
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.client.SubordinateListingFilter;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;

import java.net.URI;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * A {@link PeerDiscovery} that lists the subordinates of an entity at its subordinate listing endpoint (OpenID
 * Federation 1.0, Section 8.2), with the filters of the endpoint. It lists one level, or, with a depth, also the
 * subordinates of the Intermediates below.
 * <p>
 * The Intermediates are found with the {@code intermediate} filter. A responder that does not know which subordinates
 * are Intermediates may answer with all of them, so an entity below that publishes no listing endpoint is taken for a
 * leaf, and is not a failure. A responder that does not support a filter answers {@code unsupported_parameter}; the
 * listing is then made again without filters, and the entities of other Entity Types that it gives are rejected when
 * they are resolved.
 * </p>
 * <p>
 * The limits on the number of entities and of requests make the result incomplete when they are reached. Requests
 * are listings and the fetches of Entity Configurations made to find the listing endpoints.
 * </p>
 *
 * @author Martin Lindström
 */
public class ListingPeerDiscovery implements PeerDiscovery {

  /** The default limit on the number of entities: 10,000. */
  public static final int DEFAULT_MAX_ENTITIES = 10_000;

  /** The default limit on the number of requests: 1,000. */
  public static final int DEFAULT_MAX_REQUESTS = 1_000;

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(ListingPeerDiscovery.class);

  /** The error code of a responder that does not support a filter. */
  private static final String UNSUPPORTED_PARAMETER = "unsupported_parameter";

  /** The filter that lists the Intermediates. */
  private static final SubordinateListingFilter INTERMEDIATES =
      new SubordinateListingFilter(List.of(), null, null, true);

  /** The federation client. */
  private final FederationClient client;

  /** The entity whose subordinates are listed. */
  private final EntityID entityId;

  /** The listing endpoint of the entity, or {@code null} to read it from its Entity Configuration. */
  private final @Nullable URI listingEndpoint;

  /** The filter. */
  private final SubordinateListingFilter filter;

  /** How many levels of Intermediates below the entity are listed too. */
  private final int maxDepth;

  /** The limit on the number of entities. */
  private final int maxEntities;

  /** The limit on the number of requests. */
  private final int maxRequests;

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param entityId the entity whose subordinates are listed, a Trust Anchor or an Intermediate
   * @param listingEndpoint the listing endpoint of the entity, or {@code null} to read it from the entity's Entity
   *     Configuration
   * @param filter the filter of the listing, or {@code null} for none
   * @param maxDepth how many levels of Intermediates below the entity are listed too, or {@code null} for 0, which
   *     lists the entity's subordinates only
   * @param maxEntities the limit on the number of entities, or {@code null} for {@link #DEFAULT_MAX_ENTITIES}
   * @param maxRequests the limit on the number of requests, or {@code null} for {@link #DEFAULT_MAX_REQUESTS}
   * @throws IllegalArgumentException if a limit is out of range
   */
  public ListingPeerDiscovery(final @NonNull FederationClient client, final @NonNull EntityID entityId,
      final @Nullable URI listingEndpoint, final @Nullable SubordinateListingFilter filter,
      final @Nullable Integer maxDepth, final @Nullable Integer maxEntities, final @Nullable Integer maxRequests) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
    this.listingEndpoint = listingEndpoint;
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
    final Run run = new Run();
    final Set<EntityID> visited = new HashSet<>(Set.of(this.entityId));
    final Deque<Level> queue = new ArrayDeque<>(List.of(new Level(this.entityId, 0)));
    while (!queue.isEmpty()) {
      final Level level = queue.poll();
      final Endpoint endpoint = this.endpoint(run, level);
      if (endpoint == null) {
        if (run.stopped) {
          break;
        }
        continue;
      }
      final List<EntityID> subordinates = this.list(run, endpoint, this.filter);
      if (subordinates == null) {
        if (run.stopped) {
          break;
        }
        continue;
      }
      log.trace("The listing under {}: {} lists {} subordinate(s)", this.entityId, level.entityId(),
          subordinates.size());
      for (final EntityID subordinate : subordinates) {
        if (run.found.size() >= this.maxEntities && !run.found.contains(subordinate)) {
          log.debug("The listing under {} stops at the limit of {} entities", this.entityId, this.maxEntities);
          return new PeerDiscoveryResult(run.found, false);
        }
        run.found.add(subordinate);
      }
      if (level.depth() >= this.maxDepth) {
        continue;
      }
      final List<EntityID> intermediates = this.filter.equals(SubordinateListingFilter.NONE)
          ? subordinates
          : this.list(run, endpoint, INTERMEDIATES);
      if (intermediates == null) {
        if (run.stopped) {
          break;
        }
        continue;
      }
      for (final EntityID intermediate : intermediates) {
        if (visited.add(intermediate)) {
          queue.add(new Level(intermediate, level.depth() + 1));
        }
      }
    }
    log.debug("The listing under {} found {} entities{}", this.entityId, run.found.size(),
        run.complete ? "" : ", but not all calls succeeded");
    return new PeerDiscoveryResult(run.found, run.complete);
  }

  /**
   * Gives the listing endpoint of an entity: the configured one for the starting entity, or the one in its Entity
   * Configuration. An entity below the starting entity that publishes no listing endpoint is a leaf.
   *
   * @param run the run
   * @param level the entity and its depth
   * @return the endpoint, or {@code null} if the entity is a leaf or its endpoint could not be found
   */
  private @Nullable Endpoint endpoint(final @NonNull Run run, final @NonNull Level level) {
    if (level.depth() == 0 && this.listingEndpoint != null) {
      return new Endpoint(this.listingEndpoint, null);
    }
    if (run.limitReached()) {
      return null;
    }
    try {
      final EntityConfigurationJwt configuration = this.client.entityConfiguration(level.entityId());
      final Map<String, Object> metadata = configuration.getClaimsSet().getMetadata(EntityType.FEDERATION_ENTITY);
      if (level.depth() > 0 && (metadata == null
          || metadata.get(FederationEndpoint.SUBORDINATE_LISTING.getMetadataParameter()) == null)) {
        log.trace("{} publishes no listing endpoint, and is taken for a leaf", level.entityId());
        return null;
      }
      return new Endpoint(FederationEndpoint.SUBORDINATE_LISTING.getEndpointUri(configuration), configuration);
    }
    catch (final FederationFetchException e) {
      log.warn("The listing endpoint of {} could not be found: {}", level.entityId(), e.getMessage());
      run.complete = false;
      return null;
    }
  }

  /**
   * Lists the subordinates at a listing endpoint. If the responder does not support the filter, the listing is made
   * again without filters.
   *
   * @param run the run
   * @param endpoint the listing endpoint
   * @param listingFilter the filter
   * @return the subordinates, or {@code null} if they could not be listed
   */
  private @Nullable List<EntityID> list(final @NonNull Run run, final @NonNull Endpoint endpoint,
      final @NonNull SubordinateListingFilter listingFilter) {
    if (run.limitReached()) {
      return null;
    }
    try {
      return endpoint.configuration() != null
          ? this.client.subordinateListing(endpoint.configuration(), listingFilter)
          : this.client.subordinateListing(endpoint.uri(), listingFilter);
    }
    catch (final FederationFetchException e) {
      if (!listingFilter.equals(SubordinateListingFilter.NONE)
          && UNSUPPORTED_PARAMETER.equals(e.getError().errorCode())) {
        log.debug("The listing endpoint {} does not support the filter, and is asked without filters",
            endpoint.uri());
        return this.list(run, endpoint, SubordinateListingFilter.NONE);
      }
      log.warn("The listing under {}: the subordinates could not be listed at {}: {}", this.entityId, endpoint.uri(),
          e.getMessage());
      run.complete = false;
      return null;
    }
  }

  /**
   * A listing endpoint, with the Entity Configuration it was read from, so that the client knows the entity that
   * publishes it.
   *
   * @param uri the endpoint
   * @param configuration the Entity Configuration of the entity, or {@code null} for a configured endpoint
   */
  private record Endpoint(@NonNull URI uri, @Nullable EntityConfigurationJwt configuration) {
  }

  /**
   * An entity to list, and its depth below the starting entity.
   *
   * @param entityId the entity
   * @param depth the depth
   */
  private record Level(@NonNull EntityID entityId, int depth) {
  }

  /**
   * The state of a discovery run.
   */
  private final class Run {

    /** The entities found. */
    private final Set<EntityID> found = new LinkedHashSet<>();

    /** The number of requests made. */
    private int requests;

    /** Whether every request succeeded and no limit was reached. */
    private boolean complete = true;

    /** Whether the request limit was reached. */
    private boolean stopped;

    /**
     * Counts a request, unless the limit is reached.
     *
     * @return whether the limit is reached, so that the request may not be made
     */
    private boolean limitReached() {
      if (this.requests >= ListingPeerDiscovery.this.maxRequests) {
        if (!this.stopped) {
          log.debug("The listing under {} stops at the limit of {} requests", ListingPeerDiscovery.this.entityId,
              ListingPeerDiscovery.this.maxRequests);
        }
        this.stopped = true;
        this.complete = false;
        return true;
      }
      this.requests++;
      return false;
    }
  }

}
