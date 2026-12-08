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
package se.swedenconnect.oidf.base.trust;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * The options of a build of trust chains with {@link TrustChainBuilder}. The options are immutable; each
 * {@code with} method gives a copy with one option changed, so a caller can keep one object and reuse it.
 * <ul>
 * <li>The Trust Anchors that a chain may end at. Required. When building bottom-up, a path stops when it reaches
 * one of them. When building top-down, the search starts at each of them.</li>
 * <li>The {@link Direction}, bottom-up by default.</li>
 * <li>Hints: entities that host the subject's Entity Configuration, and known paths from a Trust Anchor down to the
 * subject. When the hints give at least one chain, the build stops there, so a hint narrows the build.</li>
 * <li>Excluded entities. No returned chain goes through one of them, and they are never followed.</li>
 * <li>The subject's Entity Configuration, if the caller already has it (OpenID Federation 1.0, Section 10.1). It is
 * then used instead of fetching it.</li>
 * <li>The maximum path length, as the number of Intermediates between the subject and the Trust Anchor (no limit by
 * default), and the maximum number of calls to the federation client in one build (default
 * {@value #DEFAULT_MAX_REQUESTS}), which bounds the work of a build.</li>
 * <li>Optionally a validator and the context to validate in, so that only valid chains count as found.</li>
 * </ul>
 *
 * @author Martin Lindström
 */
public final class TrustChainBuildOptions {

  /**
   * The default maximum number of Intermediates between the subject and the Trust Anchor: no limit. The work of a
   * build is bounded by the maximum number of requests, and an entity already in a path is never followed again.
   */
  public static final int DEFAULT_MAX_PATH_LENGTH = Integer.MAX_VALUE;

  /** The default maximum number of calls to the federation client in one build. */
  public static final int DEFAULT_MAX_REQUESTS = 1000;

  /**
   * The direction in which chains are built.
   */
  public enum Direction {

    /**
     * From the subject's Entity Configuration upward through {@code authority_hints} (OpenID Federation 1.0, Section
     * 10.1). It needs few requests, but needs the subject's Entity Configuration at its configuration endpoint, or
     * given in the options.
     */
    BOTTOM_UP,

    /**
     * From each Trust Anchor downward through the subordinate listings, fetching each Subordinate Statement before the
     * Entity Configuration of its subject. It finds subjects whose Entity Configuration is hosted elsewhere and given
     * by {@code ec_location} (OpenID Federation Entity Configuration Hosting 1.0), but searches the whole federation
     * below each Trust Anchor.
     */
    TOP_DOWN
  }

  /** The Trust Anchors. */
  private final Set<EntityID> trustAnchors;

  /** The direction. */
  private final Direction direction;

  /** Entities that host the subject's Entity Configuration. */
  private final List<EntityID> hostingEntities;

  /** Known paths, each from a Trust Anchor down to the subject's immediate superior. */
  private final List<List<EntityID>> knownPaths;

  /** Entities that no chain may go through. */
  private final Set<EntityID> excludedEntities;

  /** The subject's Entity Configuration, if known. */
  private final @Nullable EntityConfigurationJwt subjectConfiguration;

  /** The maximum number of Intermediates. */
  private final int maxPathLength;

  /** The maximum number of calls to the federation client. */
  private final int maxRequests;

  /** The validator for the chains found, or {@code null}. */
  private final @Nullable TrustChainValidator validator;

  /** The context the chains found are validated in, or {@code null}. */
  private final @Nullable EntityTrust validationTrust;

  /**
   * Constructor.
   */
  private TrustChainBuildOptions(final @NonNull Set<EntityID> trustAnchors, final @NonNull Direction direction,
      final @NonNull List<EntityID> hostingEntities, final @NonNull List<List<EntityID>> knownPaths,
      final @NonNull Set<EntityID> excludedEntities, final @Nullable EntityConfigurationJwt subjectConfiguration,
      final int maxPathLength, final int maxRequests, final @Nullable TrustChainValidator validator,
      final @Nullable EntityTrust validationTrust) {
    this.trustAnchors = trustAnchors;
    this.direction = direction;
    this.hostingEntities = hostingEntities;
    this.knownPaths = knownPaths;
    this.excludedEntities = excludedEntities;
    this.subjectConfiguration = subjectConfiguration;
    this.maxPathLength = maxPathLength;
    this.maxRequests = maxRequests;
    this.validator = validator;
    this.validationTrust = validationTrust;
  }

  /**
   * Creates options with the given Trust Anchors and the defaults for everything else.
   *
   * @param trustAnchors the Trust Anchors that a chain may end at
   * @return the options
   * @throws IllegalArgumentException if the collection is empty or holds an invalid entity identifier
   */
  public static @NonNull TrustChainBuildOptions of(final @NonNull Collection<EntityID> trustAnchors) {
    final Set<EntityID> anchors = entitySet(trustAnchors, "trustAnchors");
    if (anchors.isEmpty()) {
      throw new IllegalArgumentException("At least one Trust Anchor is required");
    }
    return new TrustChainBuildOptions(anchors, Direction.BOTTOM_UP, List.of(), List.of(), Set.of(), null,
        DEFAULT_MAX_PATH_LENGTH, DEFAULT_MAX_REQUESTS, null, null);
  }

  /**
   * Creates options with the given Trust Anchors and the defaults for everything else.
   *
   * @param trustAnchors the Trust Anchors that a chain may end at
   * @return the options
   * @throws IllegalArgumentException if no Trust Anchor is given, or an entity identifier is invalid
   */
  public static @NonNull TrustChainBuildOptions of(final @NonNull EntityID... trustAnchors) {
    return of(List.of(trustAnchors));
  }

  /**
   * Creates options with the entities of an {@link EntityTrust} as Trust Anchors, and the defaults for everything
   * else. Only the entity identifiers are used; to also validate the chains found, use
   * {@link #withValidation(TrustChainValidator, EntityTrust)}.
   *
   * @param entityTrust the trusted entities
   * @return the options
   */
  public static @NonNull TrustChainBuildOptions of(final @NonNull EntityTrust entityTrust) {
    return of(Objects.requireNonNull(entityTrust, "entityTrust must not be null").getTrustedEntities().stream()
        .map(TrustedEntity::getEntityId).toList());
  }

  /**
   * Gives a copy with another direction.
   *
   * @param direction the direction
   * @return the new options
   */
  public @NonNull TrustChainBuildOptions withDirection(final @NonNull Direction direction) {
    Objects.requireNonNull(direction, "direction must not be null");
    return new TrustChainBuildOptions(this.trustAnchors, direction, this.hostingEntities, this.knownPaths,
        this.excludedEntities, this.subjectConfiguration, this.maxPathLength, this.maxRequests, this.validator,
        this.validationTrust);
  }

  /**
   * Gives a copy with entities that host the subject's Entity Configuration. Each is used as the subject's immediate
   * superior: its Subordinate Statement about the subject is fetched, the subject's Entity Configuration is read from
   * its {@code ec_location} or the configuration endpoint, and the chain is built bottom-up from the hosting entity.
   *
   * @param hostingEntities the hosting entities, empty for none
   * @return the new options
   * @throws IllegalArgumentException if an entity identifier is invalid
   */
  public @NonNull TrustChainBuildOptions withHostingEntities(final @NonNull List<EntityID> hostingEntities) {
    return new TrustChainBuildOptions(this.trustAnchors, this.direction,
        List.copyOf(entitySet(hostingEntities, "hostingEntities")), this.knownPaths, this.excludedEntities,
        this.subjectConfiguration, this.maxPathLength, this.maxRequests, this.validator, this.validationTrust);
  }

  /**
   * Gives a copy with known paths. A known path lists the entities from a Trust Anchor down to the subject's
   * immediate superior, for example a path from a chain built earlier. Only the statements along the path are
   * fetched.
   *
   * @param knownPaths the known paths, empty for none
   * @return the new options
   * @throws IllegalArgumentException if a path is empty, does not start with one of the Trust Anchors, has an entity
   *     twice or holds an invalid entity identifier
   */
  public @NonNull TrustChainBuildOptions withKnownPaths(final @NonNull List<List<EntityID>> knownPaths) {
    final List<List<EntityID>> paths = new ArrayList<>();
    for (final List<EntityID> path : Objects.requireNonNull(knownPaths, "knownPaths must not be null")) {
      final Set<EntityID> entities = entitySet(path, "knownPaths");
      if (entities.isEmpty()) {
        throw new IllegalArgumentException("A known path must not be empty");
      }
      if (entities.size() != path.size()) {
        throw new IllegalArgumentException("A known path must not hold an entity twice: " + path);
      }
      if (!this.trustAnchors.contains(path.getFirst())) {
        throw new IllegalArgumentException("A known path must start with one of the Trust Anchors: " + path);
      }
      paths.add(List.copyOf(path));
    }
    return new TrustChainBuildOptions(this.trustAnchors, this.direction, this.hostingEntities,
        Collections.unmodifiableList(paths), this.excludedEntities, this.subjectConfiguration, this.maxPathLength,
        this.maxRequests, this.validator, this.validationTrust);
  }

  /**
   * Gives a copy with excluded entities. No returned chain goes through an excluded entity: it is not followed in
   * {@code authority_hints}, not descended into, and a hint that names it is not used.
   *
   * @param excludedEntities the excluded entities, empty for none
   * @return the new options
   * @throws IllegalArgumentException if an entity identifier is invalid
   */
  public @NonNull TrustChainBuildOptions withExcludedEntities(final @NonNull Collection<EntityID> excludedEntities) {
    return new TrustChainBuildOptions(this.trustAnchors, this.direction, this.hostingEntities, this.knownPaths,
        entitySet(excludedEntities, "excludedEntities"), this.subjectConfiguration,
        this.maxPathLength, this.maxRequests, this.validator, this.validationTrust);
  }

  /**
   * Gives a copy with the subject's Entity Configuration, for a caller that already has it (OpenID Federation 1.0,
   * Section 10.1), for example from a request. It is then used instead of fetching it, in both directions. It must be
   * the Entity Configuration of the subject of the build, which the builder checks. Its signature is not checked
   * here; validation of the built chain checks it like any other statement.
   *
   * @param subjectConfiguration the subject's Entity Configuration, or {@code null} to fetch it
   * @return the new options
   */
  public @NonNull TrustChainBuildOptions withSubjectConfiguration(
      final @Nullable EntityConfigurationJwt subjectConfiguration) {
    return new TrustChainBuildOptions(this.trustAnchors, this.direction, this.hostingEntities, this.knownPaths,
        this.excludedEntities, subjectConfiguration, this.maxPathLength, this.maxRequests, this.validator,
        this.validationTrust);
  }

  /**
   * Gives a copy with another maximum path length. The path length is the number of Intermediates between the
   * subject and the Trust Anchor, as for {@code max_path_length} in OpenID Federation 1.0, Section 6.2.1. It applies
   * on top of the {@code max_path_length} constraints of the statements.
   *
   * @param maxPathLength the maximum number of Intermediates, zero or more
   * @return the new options
   * @throws IllegalArgumentException if the value is negative
   */
  public @NonNull TrustChainBuildOptions withMaxPathLength(final int maxPathLength) {
    if (maxPathLength < 0) {
      throw new IllegalArgumentException("maxPathLength must not be negative");
    }
    return new TrustChainBuildOptions(this.trustAnchors, this.direction, this.hostingEntities, this.knownPaths,
        this.excludedEntities, this.subjectConfiguration, maxPathLength, this.maxRequests, this.validator,
        this.validationTrust);
  }

  /**
   * Gives a copy with another maximum number of calls to the federation client in one build. Calls answered from the
   * cache count too. When the limit is reached, the build stops and gives the chains found so far.
   *
   * @param maxRequests the maximum number of calls, at least 1
   * @return the new options
   * @throws IllegalArgumentException if the value is less than 1
   */
  public @NonNull TrustChainBuildOptions withMaxRequests(final int maxRequests) {
    if (maxRequests < 1) {
      throw new IllegalArgumentException("maxRequests must be at least 1");
    }
    return new TrustChainBuildOptions(this.trustAnchors, this.direction, this.hostingEntities, this.knownPaths,
        this.excludedEntities, this.subjectConfiguration, this.maxPathLength, maxRequests, this.validator,
        this.validationTrust);
  }

  /**
   * Gives a copy that validates each chain found. A chain then counts as found only if it is valid, and an invalid
   * chain is reported as a {@link PathFailure} with {@link PathFailure.Reason#INVALID_CHAIN}. Hints that give only
   * invalid chains do not end the build, and the request limit only cuts a build short after a valid chain is found.
   *
   * @param validator the validator, or {@code null} to not validate
   * @param entityTrust the context to validate in, required with a validator
   * @return the new options
   * @throws IllegalArgumentException if only one of the two is given
   */
  public @NonNull TrustChainBuildOptions withValidation(final @Nullable TrustChainValidator validator,
      final @Nullable EntityTrust entityTrust) {
    if ((validator == null) != (entityTrust == null)) {
      throw new IllegalArgumentException("A validator and an EntityTrust must be given together");
    }
    return new TrustChainBuildOptions(this.trustAnchors, this.direction, this.hostingEntities, this.knownPaths,
        this.excludedEntities, this.subjectConfiguration, this.maxPathLength, this.maxRequests, validator,
        entityTrust);
  }

  /**
   * Gets the Trust Anchors that a chain may end at.
   *
   * @return the Trust Anchors, in the order they were given
   */
  public @NonNull Set<EntityID> getTrustAnchors() {
    return this.trustAnchors;
  }

  /**
   * Gets the direction.
   *
   * @return the direction
   */
  public @NonNull Direction getDirection() {
    return this.direction;
  }

  /**
   * Gets the entities that host the subject's Entity Configuration.
   *
   * @return the hosting entities, which may be empty
   */
  public @NonNull List<EntityID> getHostingEntities() {
    return this.hostingEntities;
  }

  /**
   * Gets the known paths.
   *
   * @return the known paths, which may be empty, each from a Trust Anchor down to the subject's immediate superior
   */
  public @NonNull List<List<EntityID>> getKnownPaths() {
    return this.knownPaths;
  }

  /**
   * Gets the excluded entities.
   *
   * @return the excluded entities, which may be empty
   */
  public @NonNull Set<EntityID> getExcludedEntities() {
    return this.excludedEntities;
  }

  /**
   * Gets the subject's Entity Configuration.
   *
   * @return the Entity Configuration, or {@code null} if it is to be fetched
   */
  public @Nullable EntityConfigurationJwt getSubjectConfiguration() {
    return this.subjectConfiguration;
  }

  /**
   * Gets the maximum number of Intermediates between the subject and the Trust Anchor.
   *
   * @return the maximum path length, {@link #DEFAULT_MAX_PATH_LENGTH} for no limit
   */
  public int getMaxPathLength() {
    return this.maxPathLength;
  }

  /**
   * Gets the maximum number of calls to the federation client in one build.
   *
   * @return the maximum number of calls
   */
  public int getMaxRequests() {
    return this.maxRequests;
  }

  /**
   * Gets the validator for the chains found.
   *
   * @return the validator, or {@code null} if the chains are not validated
   */
  public @Nullable TrustChainValidator getValidator() {
    return this.validator;
  }

  /**
   * Gets the context the chains found are validated in.
   *
   * @return the entity trust, or {@code null} if the chains are not validated
   */
  public @Nullable EntityTrust getValidationTrust() {
    return this.validationTrust;
  }

  /**
   * Copies entity identifiers into a set that keeps their order, checking each against OpenID Federation 1.0,
   * Section 1.2.
   *
   * @param entityIds the entity identifiers
   * @param name the name of the option, for the error message
   * @return the set
   * @throws IllegalArgumentException if an entity identifier is invalid
   */
  private static @NonNull Set<EntityID> entitySet(final @NonNull Collection<EntityID> entityIds,
      final @NonNull String name) {
    final Set<EntityID> set = new LinkedHashSet<>();
    for (final EntityID entityId : Objects.requireNonNull(entityIds, name + " must not be null")) {
      try {
        EntityIdentifierUtils.validate(Objects.requireNonNull(entityId, name + " must not hold null"));
      }
      catch (final InvalidEntityIdentifierException e) {
        throw new IllegalArgumentException("Invalid %s: %s".formatted(name, e.getMessage()), e);
      }
      set.add(entityId);
    }
    return Collections.unmodifiableSet(set);
  }

}
