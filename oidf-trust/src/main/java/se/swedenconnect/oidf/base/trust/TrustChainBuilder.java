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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.LibraryVersion;
import se.swedenconnect.oidf.base.builder.SubordinateStatementBuilder;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.client.SubordinateListingFilter;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.trust.event.NoTrustChainEvent;
import se.swedenconnect.oidf.base.trust.event.TrustChainListener;
import se.swedenconnect.oidf.base.trust.event.TrustChainRequestLimitEvent;
import se.swedenconnect.oidf.base.trust.validation.ConstraintsCheck;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidationException;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.io.Serial;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Builds trust chains for an entity (OpenID Federation 1.0, Section 10.1) to the Trust Anchors given in the
 * {@link TrustChainBuildOptions}. All statements are fetched through the given {@link FederationClient}, so its
 * caching applies.
 * <p>
 * A build first follows the hints of the options, if any. If they give at least one chain, the build stops there.
 * Otherwise it builds in the direction of the options:
 * </p>
 * <ul>
 * <li>Bottom-up: from the subject's Entity Configuration through {@code authority_hints}. A path stops when it
 * reaches one of the Trust Anchors.</li>
 * <li>Top-down: from each Trust Anchor through the subordinate listings, descending into the Intermediates, until the
 * whole federation below the Trust Anchor has been searched. The Intermediates are listed with the
 * {@code intermediate} filter; if a server does not support it, the Entity Configuration of each subordinate is
 * fetched, and those that publish a fetch endpoint are treated as Intermediates. The subject's Entity Configuration
 * is read from the {@code ec_location} of the Subordinate Statement about it (OpenID Federation Entity Configuration
 * Hosting 1.0), or from its configuration endpoint.</li>
 * </ul>
 * <p>
 * Paths that break are given up and reported as {@link PathFailure}s; the build fails only if no chain is found. The
 * {@code max_path_length}, {@code naming_constraints} and {@code registration_policy} constraints of the Subordinate
 * Statements are checked while building, so that paths that cannot be valid are given up early. A statement about an
 * Intermediate is checked against the {@code registration_policy} rules when it is fetched, and the statement about
 * the subject when the subject's Entity Configuration is known. Signatures and time claims are only checked if
 * the options have a validator ({@link TrustChainBuildOptions#withValidation(TrustChainValidator, EntityTrust)});
 * otherwise the chains must be validated before they are used.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustChainBuilder {

  /** Class logger. */
  private static final Logger log = LoggerFactory.getLogger(TrustChainBuilder.class);

  /** The listing filter for Intermediates. */
  private static final SubordinateListingFilter INTERMEDIATES =
      new SubordinateListingFilter(List.of(), null, null, Boolean.TRUE);

  /** The error code of a server that does not support a listing filter (OpenID Federation 1.0, Section 8.2.1). */
  private static final String UNSUPPORTED_PARAMETER = "unsupported_parameter";

  /** The federation client. */
  private final FederationClient client;

  /** The listeners. */
  private final FederationListeners listeners;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param client the federation client
   */
  public TrustChainBuilder(final @NonNull FederationClient client) {
    this(client, null, null);
  }

  /**
   * Constructor for a builder that tells the {@link TrustChainListener}s when a build stops at the request limit, and
   * when no chain is found.
   *
   * @param client the federation client
   * @param listeners the listeners, or {@code null} for none
   * @param clockSettings the clock settings for the time of the events, or {@code null} for
   *     {@link ClockSettings#defaults()}
   */
  public TrustChainBuilder(final @NonNull FederationClient client, final @Nullable FederationListeners listeners,
      final @Nullable ClockSettings clockSettings) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.listeners = listeners != null ? listeners : new FederationListeners();
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Builds the trust chains for an entity.
   *
   * @param subject the entity to build trust chains for
   * @param options the options of the build
   * @return the chains found, with the paths that were given up
   * @throws TrustChainException if no chain is found
   * @throws IllegalArgumentException if the subject is not a valid entity identifier, or the subject's Entity
   *     Configuration of the options is not the subject's
   */
  public @NonNull TrustChainBuildResult build(final @NonNull EntityID subject,
      final @NonNull TrustChainBuildOptions options) throws TrustChainException {
    try {
      EntityIdentifierUtils.validate(Objects.requireNonNull(subject, "subject must not be null"));
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new IllegalArgumentException("Invalid subject: " + e.getMessage(), e);
    }
    Objects.requireNonNull(options, "options must not be null");
    final EntityConfigurationJwt subjectConfiguration = options.getSubjectConfiguration();
    if (subjectConfiguration != null && !subject.equals(subjectConfiguration.getSubject())) {
      throw new IllegalArgumentException("The subject's Entity Configuration of the options is about %s, not %s"
          .formatted(subjectConfiguration.getSubject(), subject));
    }
    return new Build(subject, options).run();
  }

  /**
   * One build. It holds the state that is collected while building.
   */
  private final class Build {

    /** The subject. */
    private final EntityID subject;

    /** The options. */
    private final TrustChainBuildOptions options;

    /** The chains found. */
    private final List<TrustChain> chains = new ArrayList<>();

    /** The entity paths of the chains found, to not add the same chain twice. */
    private final Set<List<EntityID>> chainPaths = new HashSet<>();

    /** The paths that were given up. */
    private final List<PathFailure> failures = new ArrayList<>();

    /** The number of calls made to the federation client. */
    private int requests;

    /**
     * Constructor.
     *
     * @param subject the subject
     * @param options the options
     */
    Build(final @NonNull EntityID subject, final @NonNull TrustChainBuildOptions options) {
      this.subject = subject;
      this.options = options;
    }

    /**
     * Runs the build.
     *
     * @return the result
     * @throws TrustChainException if no chain is found
     */
    @NonNull TrustChainBuildResult run() throws TrustChainException {
      log.debug("Building trust chains for '{}' to {} ({}, maximum path length {}, request limit {})", this.subject,
          this.options.getTrustAnchors(), this.options.getDirection(),
          this.options.getMaxPathLength() == TrustChainBuildOptions.DEFAULT_MAX_PATH_LENGTH
              ? "no"
              : this.options.getMaxPathLength(),
          this.options.getMaxRequests());
      boolean fromHints = false;
      boolean limitReached = false;
      try {
        if (this.options.getExcludedEntities().contains(this.subject)) {
          this.fail(List.of(this.subject), this.subject, PathFailure.Reason.EXCLUDED, "The subject is excluded");
        }
        else {
          this.followHints();
          fromHints = !this.chains.isEmpty();
          if (!fromHints) {
            if (!this.options.getKnownPaths().isEmpty() || !this.options.getHostingEntities().isEmpty()) {
              log.debug("No trust chain for '{}' from the known paths and hosting entities, building {}",
                  this.subject, this.options.getDirection());
            }
            if (this.options.getDirection() == TrustChainBuildOptions.Direction.TOP_DOWN) {
              this.topDown();
            }
            else {
              this.bottomUp();
            }
          }
        }
      }
      catch (final RequestLimitReached e) {
        limitReached = true;
        log.info("Building trust chains for '{}' stopped after {} requests, {} chain(s) found", this.subject,
            this.requests, this.chains.size());
        TrustChainBuilder.this.listeners.publish(TrustChainListener.class,
            () -> new TrustChainRequestLimitEvent(TrustChainBuilder.this.clockSettings.now(), this.subject,
                this.options.getTrustAnchors(), this.chains.size()),
            TrustChainListener::onRequestLimitReached);
      }
      if (this.chains.isEmpty()) {
        final boolean limit = limitReached;
        log.info("No trust chain found for '{}' to any of {}{}, {} path(s) failed", this.subject,
            this.options.getTrustAnchors(), limitReached ? " before the request limit was reached" : "",
            this.failures.size());
        TrustChainBuilder.this.listeners.publish(TrustChainListener.class,
            () -> new NoTrustChainEvent(TrustChainBuilder.this.clockSettings.now(), this.subject,
                this.options.getTrustAnchors(), this.failures, limit),
            TrustChainListener::onNoTrustChain);
        throw new TrustChainException("No trust chain found for %s to any of %s%s".formatted(this.subject,
            this.options.getTrustAnchors(), limitReached ? " before the request limit was reached" : ""),
            this.failures, limitReached);
      }
      final List<TrustChain> sorted = new ArrayList<>(this.chains);
      sorted.sort(Comparator.comparingInt(TrustChain::getLength));
      log.debug("Built {} trust chain(s) for '{}' with {} requests", sorted.size(), this.subject, this.requests);
      return new TrustChainBuildResult(sorted, this.failures, limitReached, fromHints);
    }

    /**
     * Follows the known paths and the hosting entities of the options.
     */
    private void followHints() {
      for (final List<EntityID> knownPath : this.options.getKnownPaths()) {
        this.followKnownPath(knownPath);
      }
      for (final EntityID hostingEntity : this.options.getHostingEntities()) {
        this.followHostingEntity(hostingEntity);
      }
    }

    /**
     * Follows a known path from a Trust Anchor down to the subject's immediate superior.
     *
     * @param knownPath the entities of the path, the Trust Anchor first
     */
    private void followKnownPath(final @NonNull List<EntityID> knownPath) {
      log.debug("Following the known path {} to build a trust chain for '{}'", knownPath, this.subject);
      for (final EntityID entity : knownPath) {
        if (this.options.getExcludedEntities().contains(entity)) {
          this.fail(knownPath, entity, PathFailure.Reason.EXCLUDED, "The known path holds an excluded entity");
          return;
        }
        if (entity.equals(this.subject)) {
          this.fail(knownPath, entity, PathFailure.Reason.INVALID_HINT, "The known path holds the subject");
          return;
        }
      }
      final List<EntityID> visited = new ArrayList<>();
      final List<SubordinateStatementJwt> statements = new ArrayList<>();
      try {
        final EntityID trustAnchor = knownPath.getFirst();
        visited.add(trustAnchor);
        final EntityConfigurationJwt trustAnchorConfiguration = this.entityConfiguration(trustAnchor);
        EntityConfigurationJwt current = trustAnchorConfiguration;
        for (final EntityID entity : knownPath.subList(1, knownPath.size())) {
          visited.add(entity);
          statements.add(this.subordinateStatement(current, entity));
          current = this.entityConfiguration(entity);
        }
        this.subjectBelow(knownPath, statements, current, trustAnchorConfiguration);
      }
      catch (final PathBroken e) {
        this.fail(visited, visited.getLast(), e);
      }
    }

    /**
     * Follows an entity that hosts the subject's Entity Configuration: fetches its Subordinate Statement about the
     * subject and the subject's Entity Configuration, and builds upward from the hosting entity.
     *
     * @param hostingEntity the hosting entity
     */
    private void followHostingEntity(final @NonNull EntityID hostingEntity) {
      log.debug("Following the hosting entity {} to build a trust chain for '{}'", hostingEntity, this.subject);
      final List<EntityID> path = List.of(this.subject, hostingEntity);
      if (this.options.getExcludedEntities().contains(hostingEntity)) {
        this.fail(path, hostingEntity, PathFailure.Reason.EXCLUDED, "The hosting entity is excluded");
        return;
      }
      if (hostingEntity.equals(this.subject)) {
        this.fail(path, hostingEntity, PathFailure.Reason.INVALID_HINT, "The subject is given as its own host");
        return;
      }
      final boolean trustAnchor = this.options.getTrustAnchors().contains(hostingEntity);
      if (!trustAnchor && this.options.getMaxPathLength() < 1) {
        this.fail(path, hostingEntity, PathFailure.Reason.MAX_PATH_LENGTH,
            "The hosting entity would be an Intermediate, but the maximum path length is 0");
        return;
      }
      try {
        final EntityConfigurationJwt hostConfiguration = this.entityConfiguration(hostingEntity);
        final SubordinateStatementJwt statement = this.subordinateStatement(hostConfiguration, this.subject);
        final List<SubordinateStatementJwt> statements = List.of(statement);
        final EntityConfigurationJwt subjectConfiguration = this.subjectConfiguration(statement);
        this.checkConstraints(path, statements, subjectConfiguration);
        if (trustAnchor) {
          this.addChain(subjectConfiguration, statements, hostConfiguration);
        }
        else {
          this.upward(path, statements, subjectConfiguration, hostConfiguration);
        }
      }
      catch (final PathBroken e) {
        this.fail(path, hostingEntity, e);
      }
    }

    /**
     * Builds bottom-up from the subject's Entity Configuration.
     */
    private void bottomUp() {
      final List<EntityID> path = List.of(this.subject);
      final EntityConfigurationJwt subjectConfiguration;
      try {
        subjectConfiguration = this.subjectConfiguration(null);
      }
      catch (final PathBroken e) {
        this.fail(path, this.subject, e);
        return;
      }
      if (this.options.getTrustAnchors().contains(this.subject)) {
        this.addChain(subjectConfiguration, List.of(), subjectConfiguration);
        return;
      }
      this.upward(path, List.of(), subjectConfiguration, subjectConfiguration);
    }

    /**
     * Follows the {@code authority_hints} of the highest entity of a path, recursively, until a Trust Anchor is
     * reached.
     *
     * @param path the entities of the path, the subject first
     * @param statements the Subordinate Statements of the path, the one about the subject first
     * @param subjectConfiguration the subject's Entity Configuration
     * @param currentConfiguration the Entity Configuration of the highest entity of the path
     */
    private void upward(final @NonNull List<EntityID> path, final @NonNull List<SubordinateStatementJwt> statements,
        final @NonNull EntityConfigurationJwt subjectConfiguration,
        final @NonNull EntityConfigurationJwt currentConfiguration) {
      final EntityID current = path.getLast();
      final List<EntityID> authorityHints = currentConfiguration.getClaimsSet().getAuthorityHints();
      log.trace("Building trust chains for '{}': {} has the authority_hints {}", this.subject, current,
          authorityHints);
      if (authorityHints == null || authorityHints.isEmpty()) {
        this.fail(path, current, PathFailure.Reason.NO_TRUST_ANCHOR,
            "%s has no authority_hints and is not one of the Trust Anchors".formatted(current));
        return;
      }
      for (final EntityID superior : new LinkedHashSet<>(authorityHints)) {
        final List<EntityID> superiorPath = append(path, superior);
        if (this.options.getExcludedEntities().contains(superior)) {
          this.fail(superiorPath, superior, PathFailure.Reason.EXCLUDED, "The entity is excluded");
          continue;
        }
        if (path.contains(superior)) {
          this.fail(superiorPath, superior, PathFailure.Reason.LOOP, "The entity is already in the path");
          continue;
        }
        final boolean trustAnchor = this.options.getTrustAnchors().contains(superior);
        final int intermediates = trustAnchor ? path.size() - 1 : path.size();
        if (intermediates > this.options.getMaxPathLength()) {
          this.fail(superiorPath, superior, PathFailure.Reason.MAX_PATH_LENGTH,
              "The path would have %d Intermediates, the maximum is %d"
                  .formatted(intermediates, this.options.getMaxPathLength()));
          continue;
        }
        try {
          final EntityConfigurationJwt superiorConfiguration = this.entityConfiguration(superior);
          final List<SubordinateStatementJwt> superiorStatements =
              append(statements, this.subordinateStatement(superiorConfiguration, current));
          this.checkConstraints(superiorPath, superiorStatements, subjectConfiguration);
          if (trustAnchor) {
            this.addChain(subjectConfiguration, superiorStatements, superiorConfiguration);
          }
          else {
            this.upward(superiorPath, superiorStatements, subjectConfiguration, superiorConfiguration);
          }
        }
        catch (final PathBroken e) {
          this.fail(superiorPath, superior, e);
        }
      }
    }

    /**
     * Builds top-down from each Trust Anchor.
     */
    private void topDown() {
      for (final EntityID trustAnchor : this.options.getTrustAnchors()) {
        log.trace("Building trust chains for '{}': searching below the Trust Anchor {}", this.subject, trustAnchor);
        final List<EntityID> path = List.of(trustAnchor);
        if (this.options.getExcludedEntities().contains(trustAnchor)) {
          this.fail(path, trustAnchor, PathFailure.Reason.EXCLUDED, "The Trust Anchor is excluded");
          continue;
        }
        final int found = this.chains.size();
        final EntityConfigurationJwt trustAnchorConfiguration;
        try {
          trustAnchorConfiguration = this.entityConfiguration(trustAnchor);
        }
        catch (final PathBroken e) {
          this.fail(path, trustAnchor, e);
          continue;
        }
        if (trustAnchor.equals(this.subject)) {
          final EntityConfigurationJwt subjectConfiguration = this.options.getSubjectConfiguration() != null
              ? this.options.getSubjectConfiguration()
              : trustAnchorConfiguration;
          this.addChain(subjectConfiguration, List.of(), subjectConfiguration);
          continue;
        }
        this.downward(path, List.of(), trustAnchorConfiguration, trustAnchorConfiguration);
        if (this.chains.size() == found) {
          this.fail(path, trustAnchor, PathFailure.Reason.NOT_FOUND,
              "%s was not found below %s".formatted(this.subject, trustAnchor));
        }
      }
    }

    /**
     * Searches below the lowest entity of a path: builds a chain if the subject is one of its subordinates, and
     * descends into its Intermediates.
     *
     * @param path the entities of the path, the Trust Anchor first
     * @param statements the Subordinate Statements of the path, the one issued by the Trust Anchor first
     * @param currentConfiguration the Entity Configuration of the lowest entity of the path
     * @param trustAnchorConfiguration the Entity Configuration of the Trust Anchor
     */
    private void downward(final @NonNull List<EntityID> path, final @NonNull List<SubordinateStatementJwt> statements,
        final @NonNull EntityConfigurationJwt currentConfiguration,
        final @NonNull EntityConfigurationJwt trustAnchorConfiguration) {
      final EntityID current = path.getLast();
      final List<EntityID> subordinates;
      try {
        subordinates = this.call(() -> TrustChainBuilder.this.client.subordinateListing(currentConfiguration));
      }
      catch (final FederationFetchException e) {
        this.fail(path, current, PathBroken.fetch(e));
        return;
      }
      log.trace("Building trust chains for '{}': {} lists {} subordinate(s){}", this.subject, current,
          subordinates.size(), subordinates.contains(this.subject) ? ", among them the subject" : "");
      if (subordinates.contains(this.subject)) {
        this.subjectBelow(path, statements, currentConfiguration, trustAnchorConfiguration);
      }
      if (path.size() > this.options.getMaxPathLength()) {
        log.trace("Building trust chains for '{}': not descending below {}, the maximum path length is reached",
            this.subject, current);
        return;
      }
      for (final EntityID intermediate : this.intermediates(path, currentConfiguration, subordinates)) {
        if (intermediate.equals(this.subject) || this.options.getExcludedEntities().contains(intermediate)) {
          continue;
        }
        final List<EntityID> intermediatePath = append(path, intermediate);
        if (path.contains(intermediate)) {
          this.fail(intermediatePath, intermediate, PathFailure.Reason.LOOP, "The entity is already in the path");
          continue;
        }
        try {
          final List<SubordinateStatementJwt> intermediateStatements =
              append(statements, this.subordinateStatement(currentConfiguration, intermediate));
          final List<EntityID> leafFirst = new ArrayList<>(intermediatePath.reversed());
          leafFirst.addFirst(this.subject);
          final List<@Nullable SubordinateStatementJwt> leafFirstStatements = new ArrayList<>();
          leafFirstStatements.add(null);
          leafFirstStatements.addAll(intermediateStatements.reversed());
          final String broken = ConstraintsCheck.check(leafFirst, leafFirstStatements, null);
          if (broken != null) {
            log.trace("Building trust chains for '{}': not descending into {}: {}", this.subject, intermediate, broken);
            continue;
          }
          this.downward(intermediatePath, intermediateStatements, this.entityConfiguration(intermediate),
              trustAnchorConfiguration);
        }
        catch (final PathBroken e) {
          this.fail(intermediatePath, intermediate, e);
        }
      }
    }

    /**
     * Gets the Intermediates among the subordinates of an entity: with the {@code intermediate} listing filter, or,
     * if the server does not support it, by fetching the Entity Configuration of each subordinate and keeping those
     * that publish a fetch endpoint.
     *
     * @param path the entities of the path, the Trust Anchor first
     * @param configuration the Entity Configuration of the entity
     * @param subordinates all subordinates of the entity
     * @return the Intermediates
     */
    private @NonNull List<EntityID> intermediates(final @NonNull List<EntityID> path,
        final @NonNull EntityConfigurationJwt configuration, final @NonNull List<EntityID> subordinates) {
      try {
        return this.call(() -> TrustChainBuilder.this.client.subordinateListing(configuration, INTERMEDIATES));
      }
      catch (final FederationFetchException e) {
        if (!UNSUPPORTED_PARAMETER.equals(e.getError().errorCode())) {
          this.fail(path, path.getLast(), PathBroken.fetch(e));
          return List.of();
        }
      }
      log.debug("{} does not support the intermediate listing filter, fetching the Entity Configuration of its "
          + "{} subordinate(s)", path.getLast(), subordinates.size());
      final List<EntityID> intermediates = new ArrayList<>();
      for (final EntityID subordinate : subordinates) {
        if (subordinate.equals(this.subject) || this.options.getExcludedEntities().contains(subordinate)
            || path.contains(subordinate)) {
          continue;
        }
        try {
          if (publishesFetchEndpoint(this.entityConfiguration(subordinate))) {
            intermediates.add(subordinate);
          }
        }
        catch (final PathBroken e) {
          this.fail(append(path, subordinate), subordinate, e);
        }
      }
      return intermediates;
    }

    /**
     * Builds the chain for the subject below the lowest entity of a path: fetches the Subordinate Statement about the
     * subject, checks the constraints and gets the subject's Entity Configuration.
     *
     * @param path the entities of the path, the Trust Anchor first, ending with the subject's immediate superior
     * @param statements the Subordinate Statements of the path, the one issued by the Trust Anchor first
     * @param superiorConfiguration the Entity Configuration of the subject's immediate superior
     * @param trustAnchorConfiguration the Entity Configuration of the Trust Anchor
     */
    private void subjectBelow(final @NonNull List<EntityID> path,
        final @NonNull List<SubordinateStatementJwt> statements,
        final @NonNull EntityConfigurationJwt superiorConfiguration,
        final @NonNull EntityConfigurationJwt trustAnchorConfiguration) {
      final List<EntityID> subjectPath = append(path, this.subject);
      final int intermediates = path.size() - 1;
      if (intermediates > this.options.getMaxPathLength()) {
        this.fail(subjectPath, this.subject, PathFailure.Reason.MAX_PATH_LENGTH,
            "The path has %d Intermediates, the maximum is %d"
                .formatted(intermediates, this.options.getMaxPathLength()));
        return;
      }
      try {
        final SubordinateStatementJwt statement = this.subordinateStatement(superiorConfiguration, this.subject);
        final List<SubordinateStatementJwt> leafFirst = new ArrayList<>(statements.reversed());
        leafFirst.addFirst(statement);
        final EntityConfigurationJwt subjectConfiguration = this.subjectConfiguration(statement);
        this.checkConstraints(subjectPath.reversed(), leafFirst, subjectConfiguration);
        this.addChain(subjectConfiguration, leafFirst, trustAnchorConfiguration);
      }
      catch (final PathBroken e) {
        this.fail(subjectPath, this.subject, e);
      }
    }

    /**
     * Adds a chain, unless the same chain has already been found, or the options have a validator and the chain is
     * not valid.
     *
     * @param subjectConfiguration the subject's Entity Configuration
     * @param statements the Subordinate Statements, the one about the subject first
     * @param trustAnchorConfiguration the Trust Anchor's Entity Configuration
     */
    private void addChain(final @NonNull EntityConfigurationJwt subjectConfiguration,
        final @NonNull List<SubordinateStatementJwt> statements,
        final @NonNull EntityConfigurationJwt trustAnchorConfiguration) {
      final TrustChain chain = new TrustChain(subjectConfiguration, statements, trustAnchorConfiguration);
      final List<EntityID> entities = new ArrayList<>(chain.getIntermediates());
      entities.addFirst(chain.getSubject());
      entities.addLast(chain.getTrustAnchor());
      if (!this.chainPaths.add(entities)) {
        return;
      }
      final TrustChainValidator validator = this.options.getValidator();
      if (validator != null) {
        try {
          validator.validate(chain, Objects.requireNonNull(this.options.getValidationTrust()));
        }
        catch (final TrustChainValidationException e) {
          this.fail(entities, chain.getTrustAnchor(), PathFailure.Reason.INVALID_CHAIN, e.getMessage());
          return;
        }
      }
      log.debug("Found the trust chain {} for '{}'", chain, this.subject);
      this.chains.add(chain);
    }

    /**
     * Gets the subject's Entity Configuration: from the options if given there, otherwise from the
     * {@code ec_location} of a Subordinate Statement about the subject, or from the configuration endpoint.
     *
     * @param statement a Subordinate Statement about the subject, or {@code null}
     * @return the Entity Configuration
     * @throws PathBroken if it cannot be obtained
     */
    private @NonNull EntityConfigurationJwt subjectConfiguration(final @Nullable SubordinateStatementJwt statement)
        throws PathBroken {
      final EntityConfigurationJwt given = this.options.getSubjectConfiguration();
      if (given != null) {
        log.trace("Building trust chains for '{}': using the subject's Entity Configuration given in the options",
            this.subject);
        return given;
      }
      final Object ecLocation = statement != null
          ? statement.getClaimsSet().getClaim(SubordinateStatementBuilder.EC_LOCATION_CLAIM_NAME)
          : null;
      if (ecLocation != null && !(ecLocation instanceof String)) {
        throw new PathBroken(PathFailure.Reason.INVALID_STATEMENT, "The ec_location of the Subordinate Statement "
            + "from %s is not a string".formatted(Objects.requireNonNull(statement).getIssuer()), null);
      }
      log.trace("Building trust chains for '{}': getting the subject's Entity Configuration{}", this.subject,
          ecLocation != null ? " from the ec_location of the Subordinate Statement" : "");
      try {
        return this.call(() -> TrustChainBuilder.this.client.entityConfiguration(this.subject, (String) ecLocation));
      }
      catch (final FederationFetchException e) {
        throw PathBroken.fetch(e);
      }
    }

    /**
     * Fetches the Entity Configuration of an entity.
     *
     * @param entityId the entity
     * @return the Entity Configuration
     * @throws PathBroken if it cannot be fetched
     */
    private @NonNull EntityConfigurationJwt entityConfiguration(final @NonNull EntityID entityId) throws PathBroken {
      log.trace("Building trust chains for '{}': getting the Entity Configuration of {}", this.subject, entityId);
      try {
        return this.call(() -> TrustChainBuilder.this.client.entityConfiguration(entityId));
      }
      catch (final FederationFetchException e) {
        throw PathBroken.fetch(e);
      }
    }

    /**
     * Fetches the Subordinate Statement of a superior about an entity, and checks that it is issued by the superior
     * and about the entity.
     *
     * @param superiorConfiguration the superior's Entity Configuration
     * @param entityId the entity
     * @return the Subordinate Statement
     * @throws PathBroken if it cannot be fetched or is not the expected statement
     */
    private @NonNull SubordinateStatementJwt subordinateStatement(
        final @NonNull EntityConfigurationJwt superiorConfiguration, final @NonNull EntityID entityId)
        throws PathBroken {
      final SubordinateStatementJwt statement;
      log.trace("Building trust chains for '{}': getting the Subordinate Statement from {} about {}", this.subject,
          superiorConfiguration.getSubject(), entityId);
      try {
        statement = this.call(() -> TrustChainBuilder.this.client.fetch(superiorConfiguration, entityId));
      }
      catch (final FederationFetchException e) {
        throw PathBroken.fetch(e);
      }
      final EntityID superior = superiorConfiguration.getSubject();
      if (!superior.equals(statement.getIssuer()) || !entityId.equals(statement.getSubject())) {
        throw new PathBroken(PathFailure.Reason.INVALID_STATEMENT,
            "Expected a Subordinate Statement from %s about %s, got one from %s about %s"
                .formatted(superior, entityId, statement.getIssuer(), statement.getSubject()), null);
      }
      return statement;
    }

    /**
     * Checks the constraints of a path.
     *
     * @param path the entities of the path, the subject first
     * @param statements the Subordinate Statements of the path, the one about the subject first
     * @param subjectConfiguration the subject's Entity Configuration, which gives its Entity Types
     * @throws PathBroken if a constraint fails
     */
    private void checkConstraints(final @NonNull List<EntityID> path,
        final @NonNull List<SubordinateStatementJwt> statements,
        final @NonNull EntityConfigurationJwt subjectConfiguration) throws PathBroken {
      final Map<String, Map<String, Object>> metadata = subjectConfiguration.getClaimsSet().getMetadata();
      final String broken = ConstraintsCheck.check(path, new ArrayList<>(statements),
          metadata == null ? Set.of() : metadata.keySet());
      if (broken != null) {
        throw new PathBroken(PathFailure.Reason.CONSTRAINTS, broken, null);
      }
    }

    /**
     * Makes a call to the federation client, counting it against the request limit.
     *
     * @param call the call
     * @param <T> the type of the result
     * @return the result
     * @throws FederationFetchException if the call fails
     * @throws RequestLimitReached if the request limit is reached
     */
    private <T> T call(final @NonNull ClientCall<T> call) throws FederationFetchException {
      if (this.requests >= this.options.getMaxRequests()) {
        throw new RequestLimitReached();
      }
      this.requests++;
      return call.call();
    }

    /**
     * Records a path that was given up.
     *
     * @param path the entities of the path
     * @param entity the entity where it broke
     * @param e why it broke
     */
    private void fail(final @NonNull List<EntityID> path, final @NonNull EntityID entity, final @NonNull PathBroken e) {
      this.fail(new PathFailure(path, entity, e.reason, e.getMessage(), e.fetchError));
    }

    /**
     * Records a path that was given up.
     *
     * @param path the entities of the path
     * @param entity the entity where it broke
     * @param reason why it broke
     * @param message a description
     */
    private void fail(final @NonNull List<EntityID> path, final @NonNull EntityID entity,
        final PathFailure.@NonNull Reason reason, final @NonNull String message) {
      this.fail(new PathFailure(path, entity, reason, message, null));
    }

    /**
     * Records a path that was given up.
     *
     * @param failure the path failure
     */
    private void fail(final @NonNull PathFailure failure) {
      log.debug("A path failed while building trust chains for '{}': {}", this.subject, failure);
      this.failures.add(failure);
    }
  }

  /**
   * Tells whether an Entity Configuration publishes a fetch endpoint, which makes the entity an Intermediate or a
   * Trust Anchor.
   *
   * @param configuration the Entity Configuration
   * @return whether it publishes a usable fetch endpoint
   */
  private static boolean publishesFetchEndpoint(final @NonNull EntityConfigurationJwt configuration) {
    try {
      FederationEndpoint.FETCH.getEndpointUri(configuration);
      return true;
    }
    catch (final FederationFetchException e) {
      return false;
    }
  }

  /**
   * Gives a new list with an element added last.
   *
   * @param list the list
   * @param element the element
   * @param <T> the type of the elements
   * @return the new list
   */
  private static <T> @NonNull List<T> append(final @NonNull List<T> list, final @NonNull T element) {
    final List<T> result = new ArrayList<>(list);
    result.add(element);
    return List.copyOf(result);
  }

  /**
   * A call to the federation client.
   *
   * @param <T> the type of the result
   */
  @FunctionalInterface
  private interface ClientCall<T> {

    /**
     * Makes the call.
     *
     * @return the result
     * @throws FederationFetchException if the call fails
     */
    T call() throws FederationFetchException;
  }

  /**
   * Thrown when the request limit of a build is reached. It stops the whole build.
   */
  private static final class RequestLimitReached extends RuntimeException {

    @Serial
    private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

    /**
     * Constructor.
     */
    RequestLimitReached() {
      super("Request limit reached", null, false, false);
    }
  }

  /**
   * Thrown when a path breaks.
   */
  private static final class PathBroken extends Exception {

    @Serial
    private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

    /** Why the path broke. */
    private final PathFailure.Reason reason;

    /** The fetch error, or {@code null}. */
    private final transient @Nullable FetchError fetchError;

    /**
     * Constructor.
     *
     * @param reason why the path broke
     * @param message a description
     * @param fetchError the fetch error, or {@code null}
     */
    PathBroken(final PathFailure.@NonNull Reason reason, final @NonNull String message,
        final @Nullable FetchError fetchError) {
      super(message, null, false, false);
      this.reason = reason;
      this.fetchError = fetchError;
    }

    /**
     * Creates the exception for a failed fetch.
     *
     * @param e the fetch exception
     * @return the exception
     */
    static @NonNull PathBroken fetch(final @NonNull FederationFetchException e) {
      return new PathBroken(PathFailure.Reason.FETCH_FAILED, e.getMessage(), e.getError());
    }
  }

}
