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
package se.swedenconnect.oidf.base.trust.resolution;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.TrustChainBuildOptions;
import se.swedenconnect.oidf.base.trust.TrustChainBuildResult;
import se.swedenconnect.oidf.base.trust.TrustChainBuilder;
import se.swedenconnect.oidf.base.trust.TrustChainException;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;
import se.swedenconnect.oidf.base.trust.trustmark.FederationTrustMarkIssuerPolicy;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkCollector;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkFetchPolicy;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkIssuerPolicy;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkStatusPolicy;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Resolves an entity by building and validating its trust chains itself, without a resolver service: resolves its
 * metadata and collects its valid trust marks (OpenID Federation 1.0, Section 10). Everything is fetched through the
 * given {@link FederationClient}, so with a caching client a repeated resolution is made from cached statements.
 * <p>
 * The chains are built with validation, and taken shortest first. A chain whose metadata cannot be resolved is not
 * valid (Section 6.1.4), and the next one is tried. The trust marks are collected for the first chain whose metadata is
 * resolved, with a {@link TrustMarkCollector}.
 * </p>
 *
 * @author Martin Lindström
 */
public class EntityResolver {

  /** Class logger. */
  private static final Logger log = LoggerFactory.getLogger(EntityResolver.class);

  /** Builds the trust chains. */
  private final TrustChainBuilder builder;

  /** Validates the trust chains. */
  private final TrustChainValidator validator;

  /** Resolves the metadata. */
  private final MetadataResolver metadataResolver;

  /** Collects the trust marks. */
  private final TrustMarkCollector trustMarkCollector;

  /** The maximum path length of the build options this resolver gives. */
  private final int maxPathLength;

  /** The maximum number of requests of the build options this resolver gives. */
  private final int maxRequests;

  /**
   * Constructor for a resolver with the default validator and policies and {@link ClockSettings#defaults()}.
   *
   * @param client the federation client
   */
  public EntityResolver(final @NonNull FederationClient client) {
    this(client, null, null, null, null, null, null, null, null);
  }

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param validator the validator for the trust chains, or {@code null} for a validator with the default steps
   * @param issuerPolicy decides which trust mark issuers are accepted, or {@code null} for a
   *     {@link FederationTrustMarkIssuerPolicy} without additional issuers
   * @param statusPolicy decides when the status of a trust mark is checked, or {@code null} for
   *     {@link TrustMarkStatusPolicy#defaultPolicy()}
   * @param fetchPolicy decides which trust marks are fetched from their issuers, or {@code null} for
   *     {@link TrustMarkFetchPolicy#none()}
   * @param listeners the listeners, given to the trust chain builder and the trust mark collector, and to the
   *     validator if none is given, or {@code null} for none
   * @param maxPathLength the maximum number of Intermediates in the build options that
   *     {@link #buildOptions(EntityTrust)} gives, or {@code null} for
   *     {@link TrustChainBuildOptions#DEFAULT_MAX_PATH_LENGTH}
   * @param maxRequests the maximum number of calls to the federation client in one build in the build options that
   *     {@link #buildOptions(EntityTrust)} gives, or {@code null} for
   *     {@link TrustChainBuildOptions#DEFAULT_MAX_REQUESTS}
   * @param clockSettings the clock settings for the time checks, or {@code null} for
   *     {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if the maximum path length is negative, or the maximum number of requests is
   *     less than 1
   */
  public EntityResolver(final @NonNull FederationClient client, final @Nullable TrustChainValidator validator,
      final @Nullable TrustMarkIssuerPolicy issuerPolicy, final @Nullable TrustMarkStatusPolicy statusPolicy,
      final @Nullable TrustMarkFetchPolicy fetchPolicy, final @Nullable FederationListeners listeners,
      final @Nullable Integer maxPathLength, final @Nullable Integer maxRequests,
      final @Nullable ClockSettings clockSettings) {
    Objects.requireNonNull(client, "client must not be null");
    this.maxPathLength = maxPathLength != null ? maxPathLength : TrustChainBuildOptions.DEFAULT_MAX_PATH_LENGTH;
    if (this.maxPathLength < 0) {
      throw new IllegalArgumentException("maxPathLength must not be negative");
    }
    this.maxRequests = maxRequests != null ? maxRequests : TrustChainBuildOptions.DEFAULT_MAX_REQUESTS;
    if (this.maxRequests < 1) {
      throw new IllegalArgumentException("maxRequests must be at least 1");
    }
    this.builder = new TrustChainBuilder(client, listeners, clockSettings);
    this.validator = validator != null
        ? validator
        : new TrustChainValidator(TrustChainValidator.defaultSteps(), listeners, clockSettings);
    this.metadataResolver = new MetadataResolver();
    this.trustMarkCollector = new TrustMarkCollector(client, this.validator, issuerPolicy, statusPolicy, fetchPolicy,
        listeners, clockSettings);
  }

  /**
   * Creates a builder.
   *
   * @param client the federation client
   * @return the builder
   */
  public static @NonNull Builder builder(final @NonNull FederationClient client) {
    return new Builder(client);
  }

  /**
   * Gives the build options for resolving in a context: bottom-up to the trusted entities of the context, with the
   * maximum path length and number of requests of this resolver. A caller that needs other options, for example a
   * known path, starts from these.
   *
   * @param entityTrust the trusted entities of the context
   * @return the build options
   */
  public @NonNull TrustChainBuildOptions buildOptions(final @NonNull EntityTrust entityTrust) {
    return TrustChainBuildOptions.of(entityTrust)
        .withMaxPathLength(this.maxPathLength)
        .withMaxRequests(this.maxRequests);
  }

  /**
   * Resolves an entity, building its trust chains bottom-up to the trusted entities of the context, with the build
   * options of {@link #buildOptions(EntityTrust)}.
   *
   * @param subject the entity to resolve
   * @param entityTrust the trusted entities of the context
   * @return the resolved entity
   * @throws EntityResolutionException if the entity cannot be resolved
   */
  public @NonNull ResolvedEntity resolve(final @NonNull EntityID subject, final @NonNull EntityTrust entityTrust)
      throws EntityResolutionException {
    return this.resolve(subject, entityTrust, this.buildOptions(entityTrust));
  }

  /**
   * Resolves an entity with the given build options, for example to build top-down or to give hints. The chains are
   * always validated with the validator of the resolver and the given context, whatever validation the options have.
   *
   * @param subject the entity to resolve
   * @param entityTrust the trusted entities of the context
   * @param buildOptions the options for building the trust chains
   * @return the resolved entity
   * @throws EntityResolutionException if the entity cannot be resolved
   */
  public @NonNull ResolvedEntity resolve(final @NonNull EntityID subject, final @NonNull EntityTrust entityTrust,
      final @NonNull TrustChainBuildOptions buildOptions) throws EntityResolutionException {
    Objects.requireNonNull(entityTrust, "entityTrust must not be null");
    log.debug("Resolving {} in '{}'", subject, entityTrust.getName());
    final TrustChainBuildResult result;
    try {
      result = this.builder.build(subject, Objects.requireNonNull(buildOptions, "buildOptions must not be null")
          .withValidation(this.validator, entityTrust));
    }
    catch (final TrustChainException e) {
      throw new EntityResolutionException(e.getErrorCode(), "No valid trust chain for %s in '%s': %s"
          .formatted(subject, entityTrust.getName(), e.getMessage()), e.getFailures(), List.of(),
          e.isRequestLimitReached());
    }
    log.debug("Resolving {} in '{}': {} valid trust chain(s), tried shortest first", subject, entityTrust.getName(),
        result.getChains().size());
    final List<MetadataResolutionException> metadataFailures = new ArrayList<>();
    for (final TrustChain chain : result.getChains()) {
      try {
        final ResolvedMetadata metadata = this.metadataResolver.resolve(chain);
        final ResolvedEntity entity =
            new ResolvedEntity(chain, metadata, this.trustMarkCollector.collect(chain, entityTrust));
        log.debug("Resolved {} in '{}'", entity, entityTrust.getName());
        return entity;
      }
      catch (final MetadataResolutionException e) {
        log.info("The metadata of {} cannot be resolved in '{}': {}", chain, entityTrust.getName(), e.getMessage());
        metadataFailures.add(e);
      }
    }
    throw new EntityResolutionException(TrustErrorCodes.METADATA_RESOLUTION_FAILED,
        "The metadata of %s cannot be resolved with any of its %d valid trust chain(s)"
        .formatted(subject, result.getChains().size()), result.getFailures(), metadataFailures);
  }

  /**
   * Builder for {@link EntityResolver}.
   */
  public static final class Builder {

    /** The federation client. */
    private final FederationClient client;

    /** The clock settings, or {@code null} for {@link ClockSettings#defaults()}. */
    private @Nullable ClockSettings clockSettings;

    /** The validator, or {@code null} for one with the default steps. */
    private @Nullable TrustChainValidator validator;

    /** The trust mark issuer policy, or {@code null} for the default. */
    private @Nullable TrustMarkIssuerPolicy issuerPolicy;

    /** The trust mark status policy, or {@code null} for the default. */
    private @Nullable TrustMarkStatusPolicy statusPolicy;

    /** The trust mark fetch policy, or {@code null} for the default. */
    private @Nullable TrustMarkFetchPolicy fetchPolicy;

    /** The listeners, or {@code null}. */
    private @Nullable FederationListeners listeners;

    /** The maximum path length, or {@code null} for the default. */
    private @Nullable Integer maxPathLength;

    /** The maximum number of requests, or {@code null} for the default. */
    private @Nullable Integer maxRequests;

    /**
     * Constructor.
     *
     * @param client the federation client
     */
    private Builder(final @NonNull FederationClient client) {
      this.client = Objects.requireNonNull(client, "client must not be null");
    }

    /**
     * Sets the clock settings for the time checks. The default is {@link ClockSettings#defaults()}.
     *
     * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
     * @return this builder
     */
    public @NonNull Builder clockSettings(final @Nullable ClockSettings clockSettings) {
      this.clockSettings = clockSettings;
      return this;
    }

    /**
     * Sets the validator for the trust chains. The default is a validator with the default steps and the clock settings
     * of the resolver.
     *
     * @param validator the validator, or {@code null} for the default
     * @return this builder
     */
    public @NonNull Builder validator(final @Nullable TrustChainValidator validator) {
      this.validator = validator;
      return this;
    }

    /**
     * Sets the policy that decides which trust mark issuers are accepted. The default is a
     * {@link FederationTrustMarkIssuerPolicy} without additional issuers.
     *
     * @param issuerPolicy the policy, or {@code null} for the default
     * @return this builder
     */
    public @NonNull Builder trustMarkIssuerPolicy(final @Nullable TrustMarkIssuerPolicy issuerPolicy) {
      this.issuerPolicy = issuerPolicy;
      return this;
    }

    /**
     * Sets the policy that decides when the status of a trust mark is checked. The default is
     * {@link TrustMarkStatusPolicy#defaultPolicy()}.
     *
     * @param statusPolicy the policy, or {@code null} for the default
     * @return this builder
     */
    public @NonNull Builder trustMarkStatusPolicy(final @Nullable TrustMarkStatusPolicy statusPolicy) {
      this.statusPolicy = statusPolicy;
      return this;
    }

    /**
     * Sets the policy that decides which trust marks are fetched from their issuers, in addition to those the subject
     * presents. The default is {@link TrustMarkFetchPolicy#none()}.
     *
     * @param fetchPolicy the policy, or {@code null} for the default
     * @return this builder
     */
    public @NonNull Builder trustMarkFetchPolicy(final @Nullable TrustMarkFetchPolicy fetchPolicy) {
      this.fetchPolicy = fetchPolicy;
      return this;
    }

    /**
     * Sets the listeners, of which the resolver calls the trust chain and trust mark listeners. The default is none.
     *
     * @param listeners the listeners, or {@code null} for none
     * @return this builder
     */
    public @NonNull Builder listeners(final @Nullable FederationListeners listeners) {
      this.listeners = listeners;
      return this;
    }

    /**
     * Sets the maximum number of Intermediates between the subject and the Trust Anchor in the build options of the
     * resolver. The default is no limit.
     *
     * @param maxPathLength the maximum number of Intermediates, zero or more
     * @return this builder
     */
    public @NonNull Builder maxPathLength(final int maxPathLength) {
      this.maxPathLength = maxPathLength;
      return this;
    }

    /**
     * Sets the maximum number of calls to the federation client in one build in the build options of the resolver.
     * The default is {@value TrustChainBuildOptions#DEFAULT_MAX_REQUESTS}.
     *
     * @param maxRequests the maximum number of calls, at least 1
     * @return this builder
     */
    public @NonNull Builder maxRequests(final int maxRequests) {
      this.maxRequests = maxRequests;
      return this;
    }

    /**
     * Builds the resolver.
     *
     * @return the resolver
     * @throws IllegalArgumentException if the maximum path length is negative, or the maximum number of requests is
     *     less than 1
     */
    public @NonNull EntityResolver build() {
      return new EntityResolver(this.client, this.validator, this.issuerPolicy, this.statusPolicy, this.fetchPolicy,
          this.listeners, this.maxPathLength, this.maxRequests, this.clockSettings);
    }
  }

}
