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
package se.swedenconnect.oidf.base.metrics;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.client.FederationEndpoint;

import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Decides which calls of the federation client are tagged with the entity identifier in metrics.
 * <p>
 * A tag whose values are entity identifiers gives one time series per entity, which is too many in a large federation.
 * By default, only the calls to the endpoints of federation services are tagged: fetch, subordinate listing, trust
 * mark, trust marked entities listing, trust mark status, resolve and historical keys. These are the Trust Anchors,
 * Intermediate Entities, trust mark issuers and resolvers, which are few. The entities in a list of their own are
 * always tagged.
 * </p>
 * <p>
 * The policy has no dependency on Micrometer, so that it can be used wherever the tags are set.
 * </p>
 *
 * @author Martin Lindström
 */
public final class EntityTagPolicy {

  /** Which calls are tagged. */
  public enum Mode {

    /** No call is tagged. */
    NONE,

    /** Calls to the endpoints of federation services are tagged. */
    FEDERATION_SERVICES,

    /** Every call where the entity is known is tagged. */
    ALL
  }

  /** The endpoints of federation services. */
  private static final Set<FederationEndpoint> FEDERATION_SERVICE_ENDPOINTS = Set.of(
      FederationEndpoint.FETCH, FederationEndpoint.SUBORDINATE_LISTING, FederationEndpoint.TRUST_MARK,
      FederationEndpoint.TRUST_MARKED_LISTING, FederationEndpoint.TRUST_MARK_STATUS, FederationEndpoint.RESOLVE,
      FederationEndpoint.HISTORICAL_KEYS);

  /** Which calls are tagged. */
  private final Mode mode;

  /** The entities that are always tagged. */
  private final List<EntityID> entities;

  /**
   * Constructor.
   *
   * @param mode which calls are tagged, or {@code null} for {@link Mode#FEDERATION_SERVICES}
   * @param entities the entities that are always tagged, or {@code null} for none
   */
  public EntityTagPolicy(final @Nullable Mode mode, final @Nullable List<EntityID> entities) {
    this.mode = mode != null ? mode : Mode.FEDERATION_SERVICES;
    this.entities = entities != null ? List.copyOf(entities) : List.of();
  }

  /**
   * Gives the default policy, which tags the calls to the endpoints of federation services.
   *
   * @return the default policy
   */
  public static @NonNull EntityTagPolicy defaults() {
    return new EntityTagPolicy(null, null);
  }

  /**
   * Gives the entity tag of a call.
   *
   * @param endpoint the endpoint that is called
   * @param entityId the entity that publishes the endpoint, or {@code null} if it is not known
   * @return the entity identifier, or {@code null} if the call is not tagged
   */
  public @Nullable String tagOf(final @NonNull FederationEndpoint endpoint, final @Nullable EntityID entityId) {
    Objects.requireNonNull(endpoint, "endpoint must not be null");
    if (entityId == null) {
      return null;
    }
    final boolean tagged = switch (this.mode) {
      case NONE -> false;
      case FEDERATION_SERVICES -> FEDERATION_SERVICE_ENDPOINTS.contains(endpoint);
      case ALL -> true;
    };
    return tagged || this.entities.contains(entityId) ? entityId.getValue() : null;
  }

  /**
   * Gives which calls are tagged.
   *
   * @return the mode
   */
  public @NonNull Mode getMode() {
    return this.mode;
  }

  /**
   * Gives the entities that are always tagged.
   *
   * @return the entities, which may be empty
   */
  public @NonNull List<EntityID> getEntities() {
    return this.entities;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String toString() {
    return "mode=%s, entities=%s".formatted(this.mode, this.entities);
  }
}
