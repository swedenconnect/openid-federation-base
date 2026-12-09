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

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.LibraryVersion;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.TrustChainBuildOptions;
import se.swedenconnect.oidf.base.trust.TrustChainBuilder;
import se.swedenconnect.oidf.base.trust.TrustChainException;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;
import se.swedenconnect.oidf.base.trust.TrustedEntity;
import se.swedenconnect.oidf.base.trust.event.FederationResolverListener;
import se.swedenconnect.oidf.base.trust.event.ResolverKeysChangedEvent;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidationException;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.io.Serial;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Knows the keys that federation resolvers sign their resolve responses with (OpenID Federation 1.0, Section
 * 8.3.2), and handles a resolver changing keys. One instance is shared by all requests, and serves any number of
 * resolvers; the resolver is given in each call.
 * <p>
 * The keys of a resolver are found in this order:
 * </p>
 * <ol>
 * <li>Keys configured for the resolver, given as {@link TrustedEntity} objects to the constructor.</li>
 * <li>The keys of a trusted entity of the {@link EntityTrust}, when the resolver is one of them, typically a Trust
 * Anchor that is also the resolver.</li>
 * <li>Keys from a trust chain for the resolver, from the {@code trust_chain} header of a response if it ends at the
 * requested Trust Anchor, or otherwise built to any trusted entity of the {@code EntityTrust}. Such keys are trusted
 * until the chain expires.</li>
 * </ol>
 * <p>
 * A response signed with a key that is not known means that the resolver may have new keys. For configured keys and
 * trusted entities, the resolver's Entity Configuration is then fetched, checked with the known keys, and its keys are
 * used (Section 11.2). Otherwise a new trust chain is built. This is done for each such response; a key that is still
 * not known is logged.
 * </p>
 * <p>
 * The keys are kept in memory. The statements they come from are cached by the {@link FederationClient}.
 * </p>
 *
 * @author Martin Lindström
 */
public class ResolverTrustManager {

  /** Class logger. */
  private static final Logger log = LoggerFactory.getLogger(ResolverTrustManager.class);

  /** The federation client. */
  private final FederationClient client;

  /** Builds the resolvers' trust chains. */
  private final TrustChainBuilder builder;

  /** Validates the resolvers' trust chains. */
  private final TrustChainValidator validator;

  /** Checks signatures and time claims. */
  private final FederationJwtVerifier verifier;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** The configured resolvers. */
  private final Map<EntityID, TrustedEntity> configured;

  /** The keys found for each resolver, beyond the configured and trusted ones. */
  private final Map<EntityID, ResolverKeys> found = new ConcurrentHashMap<>();

  /** The listeners. */
  private final FederationListeners listeners;

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param configuredResolvers resolvers whose keys are configured, or {@code null} for none
   * @param validator the validator for the resolvers' trust chains, or {@code null} for a validator with the default
   *     steps
   * @param clockSettings the clock settings for the time checks, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if a resolver is configured twice
   */
  public ResolverTrustManager(final @NonNull FederationClient client,
      final @Nullable Collection<TrustedEntity> configuredResolvers, final @Nullable TrustChainValidator validator,
      final @Nullable ClockSettings clockSettings) {
    this(client, configuredResolvers, validator, null, clockSettings);
  }

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param configuredResolvers resolvers whose keys are configured, or {@code null} for none
   * @param validator the validator for the resolvers' trust chains, or {@code null} for a validator with the default
   *     steps
   * @param listeners the listeners, of which the manager calls the {@link FederationResolverListener}s, and the
   *     builder and validator it creates call the trust chain listeners, or {@code null} for none
   * @param clockSettings the clock settings for the time checks, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if a resolver is configured twice
   */
  public ResolverTrustManager(final @NonNull FederationClient client,
      final @Nullable Collection<TrustedEntity> configuredResolvers, final @Nullable TrustChainValidator validator,
      final @Nullable FederationListeners listeners, final @Nullable ClockSettings clockSettings) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.listeners = listeners != null ? listeners : new FederationListeners();
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    this.builder = new TrustChainBuilder(client, this.listeners, this.clockSettings);
    this.validator = validator != null
        ? validator
        : new TrustChainValidator(TrustChainValidator.defaultSteps(), this.listeners, this.clockSettings);
    this.verifier = new FederationJwtVerifier(this.clockSettings);
    final Map<EntityID, TrustedEntity> resolvers = new LinkedHashMap<>();
    for (final TrustedEntity resolver : configuredResolvers != null ? configuredResolvers : List.<TrustedEntity>of()) {
      if (resolvers.put(Objects.requireNonNull(resolver, "configuredResolvers must not hold null").getEntityId(),
          resolver) != null) {
        throw new IllegalArgumentException("The resolver %s is configured twice".formatted(resolver.getEntityId()));
      }
    }
    this.configured = Map.copyOf(resolvers);
  }

  /**
   * Obtains the keys of a resolver right away, instead of at its first response. For a resolver with configured keys,
   * or one that is a trusted entity of the {@code EntityTrust}, nothing needs to be obtained. For other resolvers a
   * trust chain is built.
   *
   * @param resolver the resolver
   * @param entityTrust the trusted entities of the context
   * @throws FederationValidationException if the keys cannot be obtained
   */
  public void loadKeys(final @NonNull EntityID resolver, final @NonNull EntityTrust entityTrust)
      throws FederationValidationException {
    Objects.requireNonNull(resolver, "resolver must not be null");
    Objects.requireNonNull(entityTrust, "entityTrust must not be null");
    if (this.anchorKeys(resolver, entityTrust) == null && this.validChainKeys(resolver) == null) {
      log.debug("Loading the keys of the resolver {} with a trust chain built for it", resolver);
      this.store(resolver, this.buildChain(resolver, entityTrust), ResolverKeysChangedEvent.Source.TRUST_CHAIN);
    }
    else {
      log.debug("The keys of the resolver {} are already known", resolver);
    }
  }

  /**
   * Verifies the signature of a resolve response with the keys of the resolver. It is called by the resolver client
   * for each response, with the Trust Anchor it asked for.
   *
   * @param response the resolve response
   * @param resolver the resolver the response came from
   * @param trustAnchor the Trust Anchor given in the resolve request
   * @param entityTrust the trusted entities of the context
   * @throws FederationValidationException if the signature cannot be verified with the resolver's keys
   */
  void verify(final @NonNull ResolveResponseJwt response, final @NonNull EntityID resolver,
      final @NonNull EntityID trustAnchor, final @NonNull EntityTrust entityTrust)
      throws FederationValidationException {
    Objects.requireNonNull(response, "response must not be null");
    Objects.requireNonNull(resolver, "resolver must not be null");
    Objects.requireNonNull(trustAnchor, "trustAnchor must not be null");
    Objects.requireNonNull(entityTrust, "entityTrust must not be null");
    final String kid = response.getKeyId();
    final JWKSet known = this.knownKeys(resolver, entityTrust);
    if (known != null && known.getKeyByKeyId(kid) != null) {
      log.trace("Verifying the resolve response from {} with the known key {}", resolver, kid);
      this.verifier.verify(response, known);
      return;
    }
    log.debug("The resolve response from {} is signed with kid {}, which is not among the known keys; renewing the "
        + "keys of the resolver", resolver, kid);
    final JWKSet renewed = this.renew(resolver, trustAnchor, entityTrust, response);
    if (renewed.getKeyByKeyId(kid) == null) {
      throw new UnknownKeyException(
          "The resolve response from %s is signed with an unknown key (kid %s)".formatted(resolver, kid));
    }
    this.verifier.verify(response, renewed);
  }

  /**
   * Stores keys found for a resolver, and tells the {@link FederationResolverListener}s if they differ from the keys
   * held before.
   *
   * @param resolver the resolver
   * @param keys the keys
   * @param source how the keys were obtained
   */
  private void store(final @NonNull EntityID resolver, final @NonNull FoundKeys keys,
      final ResolverKeysChangedEvent.@NonNull Source source) {
    final ResolverKeys previous =
        this.found.put(resolver, new ResolverKeys(keys.keys(), keys.expirationTime(), source));
    final Set<String> previousKeyIds = previous != null ? keyIds(previous.keys()) : Set.of();
    final Set<String> keyIds = keyIds(keys.keys());
    if (!previousKeyIds.equals(keyIds)) {
      log.info("The keys of the resolver {} are now {}, before {} (from {})", resolver, keyIds, previousKeyIds, source);
      this.listeners.publish(FederationResolverListener.class,
          () -> new ResolverKeysChangedEvent(this.clockSettings.now(), resolver, source, previousKeyIds, keyIds),
          FederationResolverListener::onResolverKeysChanged);
    }
  }

  /**
   * Gives the key identifiers of a JWK Set.
   *
   * @param jwks the JWK Set
   * @return the key identifiers, without keys that have none
   */
  private static @NonNull Set<String> keyIds(final @NonNull JWKSet jwks) {
    return jwks.getKeys().stream()
        .map(JWK::getKeyID)
        .filter(Objects::nonNull)
        .collect(Collectors.toCollection(TreeSet::new));
  }

  /**
   * Gets the keys found for each resolver beyond its configured or trusted keys, for monitoring. They may have
   * expired; expired keys are found again when they are needed.
   *
   * @return the found keys by resolver
   */
  public @NonNull Map<EntityID, ResolverKeys> getFoundKeys() {
    return Map.copyOf(this.found);
  }

  /**
   * Gets the clock settings, for the time of the events of the resolver client.
   *
   * @return the clock settings
   */
  @NonNull ClockSettings getClockSettings() {
    return this.clockSettings;
  }

  /**
   * Gets the listeners, which the resolver client also calls.
   *
   * @return the listeners
   */
  @NonNull FederationListeners getListeners() {
    return this.listeners;
  }

  /**
   * Gets the keys known for a resolver without fetching anything: the configured or trusted keys with those found
   * from its Entity Configuration, or the keys of a chain that has not expired.
   *
   * @param resolver the resolver
   * @param entityTrust the trusted entities
   * @return the keys, or {@code null} if none are known
   */
  private @Nullable JWKSet knownKeys(final @NonNull EntityID resolver, final @NonNull EntityTrust entityTrust) {
    final JWKSet anchor = this.anchorKeys(resolver, entityTrust);
    final ResolverKeys foundKeys = this.found.get(resolver);
    final JWKSet current = foundKeys != null && !this.clockSettings.isExpired(foundKeys.expirationTime())
        ? foundKeys.keys()
        : null;
    if (anchor == null) {
      return current;
    }
    return current != null ? merge(anchor, current) : anchor;
  }

  /**
   * Finds new keys for a resolver: from its Entity Configuration, checked with the configured or trusted keys, or
   * from a trust chain.
   *
   * @param resolver the resolver
   * @param trustAnchor the Trust Anchor given in the resolve request
   * @param entityTrust the trusted entities
   * @param response the resolve response, whose {@code trust_chain} header may hold the resolver's trust chain
   * @return the keys found
   * @throws FederationValidationException if no keys can be found
   */
  private @NonNull JWKSet renew(final @NonNull EntityID resolver, final @NonNull EntityID trustAnchor,
      final @NonNull EntityTrust entityTrust, final @NonNull ResolveResponseJwt response)
      throws FederationValidationException {
    final JWKSet anchor = this.anchorKeys(resolver, entityTrust);
    if (anchor != null) {
      log.debug("Renewing the keys of the resolver {} from its Entity Configuration, verified with its configured "
          + "keys", resolver);
      final FoundKeys keys = this.fromEntityConfiguration(resolver, anchor);
      this.store(resolver, keys, ResolverKeysChangedEvent.Source.ENTITY_CONFIGURATION);
      return merge(anchor, keys.keys());
    }
    FoundKeys keys = this.fromHeaderChain(resolver, trustAnchor, entityTrust, response);
    ResolverKeysChangedEvent.Source source = ResolverKeysChangedEvent.Source.HEADER_CHAIN;
    if (keys == null) {
      log.debug("Renewing the keys of the resolver {} with a trust chain built for it", resolver);
      keys = this.buildChain(resolver, entityTrust);
      source = ResolverKeysChangedEvent.Source.TRUST_CHAIN;
    }
    else {
      log.debug("Renewing the keys of the resolver {} from the trust_chain header of its response", resolver);
    }
    this.store(resolver, keys, source);
    return keys.keys();
  }

  /**
   * Gets the configured keys of a resolver, or its keys as a trusted entity.
   *
   * @param resolver the resolver
   * @param entityTrust the trusted entities
   * @return the keys, or {@code null} if the resolver is neither configured nor trusted
   */
  private @Nullable JWKSet anchorKeys(final @NonNull EntityID resolver, final @NonNull EntityTrust entityTrust) {
    final TrustedEntity configuredResolver = this.configured.get(resolver);
    if (configuredResolver != null) {
      return configuredResolver.getKeys();
    }
    final TrustedEntity trusted = entityTrust.getTrustedEntity(resolver);
    return trusted != null ? trusted.getKeys() : null;
  }

  /**
   * Gets the keys of a chain found earlier, if it has not expired.
   *
   * @param resolver the resolver
   * @return the keys, or {@code null}
   */
  private @Nullable JWKSet validChainKeys(final @NonNull EntityID resolver) {
    final ResolverKeys foundKeys = this.found.get(resolver);
    return foundKeys != null && !this.clockSettings.isExpired(foundKeys.expirationTime()) ? foundKeys.keys() : null;
  }

  /**
   * Gets the keys in a resolver's Entity Configuration, checked with keys that are already trusted.
   *
   * @param resolver the resolver
   * @param trustedKeys the configured or trusted keys
   * @return the keys, valid until the Entity Configuration expires
   * @throws FederationValidationException if the Entity Configuration cannot be fetched or is not valid
   */
  private @NonNull FoundKeys fromEntityConfiguration(final @NonNull EntityID resolver,
      final @NonNull JWKSet trustedKeys) throws FederationValidationException {
    final EntityConfigurationJwt configuration;
    try {
      configuration = this.client.entityConfiguration(resolver);
    }
    catch (final FederationFetchException e) {
      throw new FederationValidationException(e.getErrorCode(),
          "The Entity Configuration of the resolver %s cannot be fetched: %s".formatted(resolver, e.getMessage()), e);
    }
    try {
      this.verifier.verify(configuration, trustedKeys);
    }
    catch (final FederationValidationException e) {
      throw new FederationValidationException(e.getErrorCode(),
          ("The Entity Configuration of the resolver %s is not valid with its "
          + "known keys: %s").formatted(resolver, e.getMessage()), e);
    }
    return new FoundKeys(configuration.getJwks(), configuration.getExpirationTime());
  }

  /**
   * Gets the resolver's keys from the trust chain in the {@code trust_chain} header of a response, if there is one,
   * it ends at the requested Trust Anchor and it is valid.
   *
   * @param resolver the resolver
   * @param trustAnchor the Trust Anchor given in the resolve request
   * @param entityTrust the trusted entities
   * @param response the resolve response
   * @return the keys, or {@code null} if the header gives none
   */
  private @Nullable FoundKeys fromHeaderChain(final @NonNull EntityID resolver, final @NonNull EntityID trustAnchor,
      final @NonNull EntityTrust entityTrust, final @NonNull ResolveResponseJwt response) {
    final List<EntityStatementJwt> statements = response.getHeaderTrustChain();
    if (statements == null) {
      return null;
    }
    try {
      final TrustChain chain = TrustChain.of(statements);
      if (!resolver.equals(chain.getSubject()) || !trustAnchor.equals(chain.getTrustAnchor())) {
        log.debug("The trust_chain header from {} is for {} and ends at {}, not at the requested Trust Anchor {}",
            resolver, chain.getSubject(), chain.getTrustAnchor(), trustAnchor);
        return null;
      }
      this.validator.validate(chain, entityTrust);
      return chainKeys(chain);
    }
    catch (final IllegalArgumentException | TrustChainValidationException e) {
      log.debug("The trust_chain header from {} cannot be used: {}", resolver, e.getMessage());
      return null;
    }
  }

  /**
   * Builds and validates a trust chain for a resolver to any trusted entity of the {@code EntityTrust}.
   *
   * @param resolver the resolver
   * @param entityTrust the trusted entities
   * @return the keys of the shortest valid chain
   * @throws FederationValidationException if no valid chain is found
   */
  private @NonNull FoundKeys buildChain(final @NonNull EntityID resolver, final @NonNull EntityTrust entityTrust)
      throws FederationValidationException {
    try {
      final TrustChain chain = this.builder.build(resolver,
          TrustChainBuildOptions.of(entityTrust).withValidation(this.validator, entityTrust)).getChains().getFirst();
      return chainKeys(chain);
    }
    catch (final TrustChainException e) {
      throw new FederationValidationException(e.getErrorCode(),
          "No valid trust chain for the resolver %s: %s".formatted(resolver, e.getMessage()), e);
    }
  }

  /**
   * Gets the resolver's keys from its trust chain: the {@code jwks} in its immediate superior's statement about it.
   *
   * @param chain the validated trust chain of the resolver
   * @return the keys, valid until the chain expires
   */
  private static @NonNull FoundKeys chainKeys(final @NonNull TrustChain chain) {
    final List<SubordinateStatementJwt> statements = chain.getSubordinateStatements();
    final JWKSet keys = statements.isEmpty()
        ? chain.getSubjectConfiguration().getJwks()
        : statements.getFirst().getJwks();
    return new FoundKeys(keys, chain.getExpirationTime());
  }

  /**
   * Gives the keys of two key sets.
   *
   * @param first the first key set
   * @param second the second key set, whose keys are left out when their {@code kid} is in the first
   * @return the keys
   */
  private static @NonNull JWKSet merge(final @NonNull JWKSet first, final @NonNull JWKSet second) {
    final List<JWK> keys = new ArrayList<>(first.getKeys());
    second.getKeys().stream().filter(key -> first.getKeyByKeyId(key.getKeyID()) == null).forEach(keys::add);
    return new JWKSet(keys);
  }

  /**
   * Keys found for a resolver, with where they came from.
   *
   * @param keys the keys
   * @param expirationTime when the statement or chain they come from expires
   * @param source how the keys were obtained
   */
  public record ResolverKeys(@NonNull JWKSet keys, @NonNull Instant expirationTime,
      ResolverKeysChangedEvent.@NonNull Source source) {
  }

  /**
   * Keys found for a resolver.
   *
   * @param keys the keys
   * @param expirationTime when the statement or chain they come from expires
   */
  private record FoundKeys(@NonNull JWKSet keys, @NonNull Instant expirationTime) {
  }

  /**
   * A resolve response signed with a key that is not the resolver's.
   */
  static final class UnknownKeyException extends FederationValidationException {

    /** For serialization. */
    @Serial
    private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

    /**
     * Constructor.
     *
     * @param message the message
     */
    UnknownKeyException(final @NonNull String message) {
      super(TrustErrorCodes.UNKNOWN_RESOLVER_KEY, message);
    }
  }

}
