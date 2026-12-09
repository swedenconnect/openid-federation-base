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
package se.swedenconnect.oidf.base.trust.trustmark;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.LibraryVersion;
import se.swedenconnect.oidf.base.client.CacheMode;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkEntry;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkStatus;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.TrustChainBuildOptions;
import se.swedenconnect.oidf.base.trust.TrustChainBuildResult;
import se.swedenconnect.oidf.base.trust.TrustChainBuilder;
import se.swedenconnect.oidf.base.trust.TrustChainException;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;
import se.swedenconnect.oidf.base.trust.TrustedEntity;
import se.swedenconnect.oidf.base.trust.event.NoTrustMarkIssuerEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkCallFailedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkListener;
import se.swedenconnect.oidf.base.trust.event.TrustMarkRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkStatusCallFailedEvent;
import se.swedenconnect.oidf.base.trust.resolution.MetadataResolver;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.io.Serial;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Collects the valid trust marks of the subject of a trust chain: those presented in the {@code trust_marks} claim of
 * the subject's Entity Configuration, or fetched from their issuers, that pass these checks.
 * <ol>
 * <li>Trust in the issuer is established with a trust chain (OpenID Federation 1.0, Section 7.3), built and
 * validated with the same {@link EntityTrust} as the subject's chain, and its metadata resolved. A chain to the
 * subject's Trust Anchor is preferred.</li>
 * <li>The {@link TrustMarkIssuerPolicy} accepts the issuer.</li>
 * <li>The trust mark is checked as in Section 7.3: its subject, type, time claims and signature with the issuer's
 * keys, and its delegation if the Trust Anchor of the issuer's chain lists an owner for the type in
 * {@code trust_mark_owners}.</li>
 * <li>If the {@link TrustMarkStatusPolicy} asks for it, the status is checked at the issuer's trust mark status
 * endpoint (Section 8.4), and must be {@code active}. A status response is used while its {@code iat} is within the
 * age given by the policy; otherwise the issuer is asked again. An issuer that publishes no status endpoint is not
 * asked.</li>
 * </ol>
 * <p>
 * Trust marks of the types in the {@link TrustMarkFetchPolicy} are also fetched from their issuers, at their trust
 * mark endpoint (Section 8.6): when the subject presents no valid one of the type, and, if the policy says so, to
 * renew one that it presents. A renewal that fails keeps the presented trust mark. A fetched trust mark is checked in
 * the same way, except for its status, since it was just issued, and an issuer named in the fetch policy is accepted
 * without the issuer policy.
 * </p>
 * <p>
 * A trust mark that fails a check, or that cannot be fetched, is left out, and the reason is logged.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustMarkCollector {

  /** Class logger. */
  private static final Logger log = LoggerFactory.getLogger(TrustMarkCollector.class);

  /** The metadata parameter of the trust mark status endpoint. */
  private static final String STATUS_ENDPOINT = "federation_trust_mark_status_endpoint";

  /** The error code of a trust mark endpoint that has no trust mark for the subject (Section 8.9). */
  private static final String NOT_FOUND = "not_found";

  /** The metadata parameter of the trust mark endpoint. */
  private static final String TRUST_MARK_ENDPOINT = "federation_trust_mark_endpoint";

  /** The federation client. */
  private final FederationClient client;

  /** Builds the issuers' trust chains. */
  private final TrustChainBuilder builder;

  /** Validates the issuers' trust chains. */
  private final TrustChainValidator validator;

  /** Resolves the issuers' metadata. */
  private final MetadataResolver metadataResolver;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** Checks signatures and time claims. */
  private final FederationJwtVerifier verifier;

  /** Decides which issuers are accepted. */
  private final TrustMarkIssuerPolicy issuerPolicy;

  /** Decides when the status is checked. */
  private final TrustMarkStatusPolicy statusPolicy;

  /** Decides which trust marks are fetched from their issuers. */
  private final TrustMarkFetchPolicy fetchPolicy;

  /** The listeners. */
  private final FederationListeners listeners;

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param validator the validator for the issuers' trust chains, or {@code null} for a validator with the default
   *     steps
   * @param issuerPolicy decides which issuers are accepted, or {@code null} for a
   *     {@link FederationTrustMarkIssuerPolicy} without additional issuers
   * @param statusPolicy decides when the status of a trust mark is checked, or {@code null} for
   *     {@link TrustMarkStatusPolicy#defaultPolicy()}
   * @param fetchPolicy decides which trust marks are fetched from their issuers, or {@code null} for
   *     {@link TrustMarkFetchPolicy#none()}
   * @param clockSettings the clock settings for the time checks, or {@code null} for {@link ClockSettings#defaults()}
   */
  public TrustMarkCollector(final @NonNull FederationClient client, final @Nullable TrustChainValidator validator,
      final @Nullable TrustMarkIssuerPolicy issuerPolicy, final @Nullable TrustMarkStatusPolicy statusPolicy,
      final @Nullable TrustMarkFetchPolicy fetchPolicy, final @Nullable ClockSettings clockSettings) {
    this(client, validator, issuerPolicy, statusPolicy, fetchPolicy, null, clockSettings);
  }

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param validator the validator for the issuers' trust chains, or {@code null} for a validator with the default
   *     steps
   * @param issuerPolicy decides which issuers are accepted, or {@code null} for a
   *     {@link FederationTrustMarkIssuerPolicy} without additional issuers
   * @param statusPolicy decides when the status of a trust mark is checked, or {@code null} for
   *     {@link TrustMarkStatusPolicy#defaultPolicy()}
   * @param fetchPolicy decides which trust marks are fetched from their issuers, or {@code null} for
   *     {@link TrustMarkFetchPolicy#none()}
   * @param listeners the listeners, of which the collector calls the {@link TrustMarkListener}s, and the builder and
   *     validator it creates call the {@link se.swedenconnect.oidf.base.trust.event.TrustChainListener}s, or
   *     {@code null} for none
   * @param clockSettings the clock settings for the time checks, or {@code null} for {@link ClockSettings#defaults()}
   */
  public TrustMarkCollector(final @NonNull FederationClient client, final @Nullable TrustChainValidator validator,
      final @Nullable TrustMarkIssuerPolicy issuerPolicy, final @Nullable TrustMarkStatusPolicy statusPolicy,
      final @Nullable TrustMarkFetchPolicy fetchPolicy, final @Nullable FederationListeners listeners,
      final @Nullable ClockSettings clockSettings) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.listeners = listeners != null ? listeners : new FederationListeners();
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    this.builder = new TrustChainBuilder(client, this.listeners, this.clockSettings);
    this.validator = validator != null
        ? validator
        : new TrustChainValidator(TrustChainValidator.defaultSteps(), this.listeners, this.clockSettings);
    this.metadataResolver = new MetadataResolver();
    this.verifier = new FederationJwtVerifier(this.clockSettings);
    this.issuerPolicy = issuerPolicy != null ? issuerPolicy : new FederationTrustMarkIssuerPolicy();
    this.statusPolicy = statusPolicy != null ? statusPolicy : TrustMarkStatusPolicy.defaultPolicy();
    this.fetchPolicy = fetchPolicy != null ? fetchPolicy : TrustMarkFetchPolicy.none();
  }

  /**
   * Collects the valid trust marks of the subject of a trust chain.
   *
   * @param chain the validated trust chain of the subject
   * @param entityTrust the trusted entities of the context, used to establish trust in the issuers
   * @return the valid trust marks, which may be empty
   */
  public @NonNull List<TrustMarkJwt> collect(final @NonNull TrustChain chain, final @NonNull EntityTrust entityTrust) {
    Objects.requireNonNull(chain, "chain must not be null");
    Objects.requireNonNull(entityTrust, "entityTrust must not be null");
    final Map<EntityID, IssuerTrust> issuers = new HashMap<>();
    final List<TrustMarkJwt> valid = new ArrayList<>();
    final List<TrustMarkJwt> toRenew = new ArrayList<>();
    final List<TrustMarkEntry> entries = chain.getSubjectConfiguration().getClaimsSet().getTrustMarkEntries();
    log.debug("Collecting the trust marks of '{}': {} presented, fetch policy for {}", chain.getSubject(),
        entries != null ? entries.size() : 0, this.fetchPolicy.getTypes());
    for (final TrustMarkEntry entry : entries != null ? entries : List.<TrustMarkEntry>of()) {
      TrustMarkJwt trustMark = null;
      try {
        trustMark = TrustMarkJwt.parse(entry.trustMark().serialize());
        if (!entry.trustMarkType().equals(trustMark.getTrustMarkType())) {
          throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
              "The trust_marks entry has type %s, the trust mark %s"
              .formatted(entry.trustMarkType(), trustMark.getTrustMarkType()));
        }
        final IssuerTrust issuer = this.issuerTrust(trustMark.getIssuer(), chain, entityTrust, issuers);
        this.verify(trustMark, chain, issuer, true);
        final TrustMarkFetchPolicy.Entry fetched = this.fetchPolicy.getEntry(trustMark.getTrustMarkType());
        if (fetched != null && fetched.getWhenPresented() == TrustMarkFetchPolicy.WhenPresented.RENEW) {
          toRenew.add(trustMark);
        }
        else {
          this.checkStatus(trustMark, issuer);
          valid.add(trustMark);
          log.debug("Accepted the trust mark of type {} from {} presented by '{}'", trustMark.getTrustMarkType(),
              trustMark.getIssuer(), chain.getSubject());
        }
      }
      catch (final FederationException e) {
        this.rejected(chain.getSubject(), entry.trustMarkType(), trustMark != null ? trustMark.getIssuer() : null,
            false, e);
      }
    }
    for (final String type : this.fetchPolicy.getTypes()) {
      if (valid.stream().anyMatch(t -> type.equals(t.getTrustMarkType()))) {
        continue;
      }
      final TrustMarkFetchPolicy.Entry entry = Objects.requireNonNull(this.fetchPolicy.getEntry(type));
      final List<TrustMarkJwt> fetched = new ArrayList<>();
      for (final EntityID issuer : this.issuersToAsk(entry, chain.getTrustAnchorConfiguration())) {
        this.fetch(type, issuer, issuer.equals(entry.getIssuer()), chain, entityTrust, issuers)
            .ifPresent(fetched::add);
      }
      if (!fetched.isEmpty()) {
        valid.addAll(fetched);
        continue;
      }
      for (final TrustMarkJwt presented : toRenew) {
        if (!type.equals(presented.getTrustMarkType())) {
          continue;
        }
        try {
          this.checkStatus(presented, this.issuerTrust(presented.getIssuer(), chain, entityTrust, issuers));
          log.debug("The trust mark of type {} for '{}' could not be renewed, the presented one is used", type,
              chain.getSubject());
          valid.add(presented);
        }
        catch (final FederationException e) {
          this.rejected(chain.getSubject(), type, presented.getIssuer(), false, e);
        }
      }
    }
    if (log.isDebugEnabled()) {
      log.debug("Collected {} valid trust mark(s) for '{}': {}", valid.size(), chain.getSubject(),
          valid.stream().map(t -> t.getTrustMarkType() + " from " + t.getIssuer()).toList());
    }
    return Collections.unmodifiableList(valid);
  }

  /**
   * Fetches a trust mark of a type for the subject of a trust chain from its issuer, outside the collection, and
   * checks it like a fetched trust mark. The issuer is the given one, or, if none is given, those that the Trust
   * Anchor of the chain lists for the type, asked in turn until one has a valid trust mark.
   *
   * @param chain the validated trust chain of the subject
   * @param entityTrust the trusted entities of the context, used to establish trust in the issuers
   * @param type the trust mark type
   * @param issuer the issuer to ask, accepted without the issuer policy, or {@code null} for those the Trust Anchor
   *     lists
   * @return the trust mark, or an empty result if no issuer has issued a valid trust mark of the type to the subject
   * @throws FederationException if no trust mark was found and an issuer could not be asked, for example because it
   *     could not be reached or trust in it could not be established
   */
  public @NonNull Optional<TrustMarkJwt> fetch(final @NonNull TrustChain chain,
      final @NonNull EntityTrust entityTrust, final @NonNull String type, final @Nullable EntityID issuer)
      throws FederationException {
    Objects.requireNonNull(chain, "chain must not be null");
    Objects.requireNonNull(entityTrust, "entityTrust must not be null");
    Objects.requireNonNull(type, "type must not be null");
    final List<EntityID> issuers = issuer != null
        ? List.of(issuer)
        : this.issuersToAsk(new TrustMarkFetchPolicy.Entry(type, null, null), chain.getTrustAnchorConfiguration());
    final Map<EntityID, IssuerTrust> established = new HashMap<>();
    FederationException failure = null;
    for (final EntityID candidate : issuers) {
      try {
        final Optional<TrustMarkJwt> trustMark =
            this.fetchChecked(type, candidate, issuer != null, chain, entityTrust, established);
        if (trustMark.isPresent()) {
          return trustMark;
        }
      }
      catch (final FederationException e) {
        failure = e;
      }
    }
    if (failure != null) {
      throw failure;
    }
    return Optional.empty();
  }

  /**
   * Fetches a trust mark from its issuer's trust mark endpoint and checks it. A trust mark that the issuer does not
   * have for the subject, a fetch that fails or a trust mark that is not valid is logged and gives an empty result.
   *
   * @param type the trust mark type
   * @param issuer the issuer
   * @param named whether the issuer is named in the fetch policy, and so accepted without the issuer policy
   * @param chain the subject's trust chain
   * @param entityTrust the trusted entities
   * @param issuers the issuers whose trust is established so far
   * @return the trust mark, or an empty result
   */
  private @NonNull Optional<TrustMarkJwt> fetch(final @NonNull String type, final @NonNull EntityID issuer,
      final boolean named, final @NonNull TrustChain chain, final @NonNull EntityTrust entityTrust,
      final @NonNull Map<EntityID, IssuerTrust> issuers) {
    try {
      return this.fetchChecked(type, issuer, named, chain, entityTrust, issuers);
    }
    catch (final FederationException e) {
      log.debug("No trust mark of type {} for '{}' from {}: {}", type, chain.getSubject(), issuer, e.getMessage());
    }
    return Optional.empty();
  }

  /**
   * Fetches a trust mark from its issuer's trust mark endpoint and checks it. A trust mark that the issuer does not
   * have for the subject, an issuer without a trust mark endpoint, or a trust mark that is not valid gives an empty
   * result. A fetch that fails, or an issuer whose trust cannot be established, gives an exception.
   *
   * @param type the trust mark type
   * @param issuer the issuer
   * @param named whether the issuer is named by the caller, and so accepted without the issuer policy
   * @param chain the subject's trust chain
   * @param entityTrust the trusted entities
   * @param issuers the issuers whose trust is established so far
   * @return the trust mark, or an empty result
   * @throws FederationException if the issuer could not be asked
   */
  private @NonNull Optional<TrustMarkJwt> fetchChecked(final @NonNull String type, final @NonNull EntityID issuer,
      final boolean named, final @NonNull TrustChain chain, final @NonNull EntityTrust entityTrust,
      final @NonNull Map<EntityID, IssuerTrust> issuers) throws FederationException {
    final IssuerTrust trust;
    try {
      trust = this.issuerTrust(issuer, chain, entityTrust, issuers);
    }
    catch (final FederationValidationException e) {
      this.rejected(chain.getSubject(), type, issuer, true, e);
      throw e;
    }
    final EntityConfigurationJwt issuerConfiguration = trust.chain().getSubjectConfiguration();
    if (lacks(issuerConfiguration, TRUST_MARK_ENDPOINT)) {
      log.debug("The trust mark issuer {} publishes no trust mark endpoint, the trust mark of type {} is not "
          + "fetched", issuer, type);
      return Optional.empty();
    }
    final TrustMarkJwt trustMark;
    log.debug("Fetching the trust mark of type {} for '{}' from {}", type, chain.getSubject(), issuer);
    try {
      trustMark = this.client.trustMark(issuerConfiguration, type, chain.getSubject());
    }
    catch (final FederationFetchException e) {
      final Integer status = e.getError().httpStatus();
      if (NOT_FOUND.equals(e.getError().errorCode()) || status != null && status == 404) {
        log.debug("The trust mark issuer {} has no trust mark of type {} for '{}'", issuer, type, chain.getSubject());
        return Optional.empty();
      }
      log.warn("The trust mark of type {} for '{}' could not be fetched from {}: {}", type, chain.getSubject(),
          issuer, e.getError());
      this.listeners.publish(TrustMarkListener.class,
          () -> new TrustMarkCallFailedEvent(this.clockSettings.now(), chain.getSubject(), type, issuer, e.getError()),
          TrustMarkListener::onTrustMarkCallFailed);
      throw e;
    }
    try {
      if (!type.equals(trustMark.getTrustMarkType()) || !issuer.equals(trustMark.getIssuer())) {
        throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
            "The trust mark endpoint of %s returned a trust mark of type %s from %s"
            .formatted(issuer, trustMark.getTrustMarkType(), trustMark.getIssuer()));
      }
      this.verify(trustMark, chain, trust, !named);
      log.debug("Accepted the trust mark of type {} from {} fetched for '{}'", type, issuer, chain.getSubject());
      return Optional.of(trustMark);
    }
    catch (final FederationException e) {
      this.rejected(chain.getSubject(), type, issuer, true, e);
      return Optional.empty();
    }
  }

  /**
   * Gets the issuers to ask for a fetched trust mark type: the issuer named in the entry, or, if it names none, those
   * that the subject's Trust Anchor lists for the type. An entry with no one to ask is a configuration error, which is
   * logged.
   *
   * @param entry the entry of the fetch policy
   * @param trustAnchor the Entity Configuration of the subject's Trust Anchor
   * @return the issuers
   */
  private @NonNull List<EntityID> issuersToAsk(final TrustMarkFetchPolicy.@NonNull Entry entry,
      final @NonNull EntityConfigurationJwt trustAnchor) {
    if (entry.getIssuer() != null) {
      return List.of(entry.getIssuer());
    }
    final Map<String, List<EntityID>> listed = trustAnchor.getClaimsSet().getTrustMarkIssuers();
    final List<EntityID> issuers = listed != null && listed.get(entry.getTrustMarkType()) != null
        ? listed.get(entry.getTrustMarkType())
        : List.of();
    if (issuers.isEmpty()) {
      log.warn("No issuer to ask for trust marks of type {}: the fetch policy names none, and the Trust Anchor {} "
          + "lists none", entry.getTrustMarkType(), trustAnchor.getSubject());
      this.listeners.publish(TrustMarkListener.class,
          () -> new NoTrustMarkIssuerEvent(this.clockSettings.now(), entry.getTrustMarkType(),
              trustAnchor.getSubject()),
          TrustMarkListener::onNoTrustMarkIssuer);
    }
    return issuers;
  }

  /**
   * Gets the established trust in an issuer, establishing it the first time.
   *
   * @param issuer the issuer
   * @param chain the subject's trust chain
   * @param entityTrust the trusted entities
   * @param issuers the issuers whose trust is established so far
   * @return the issuer's trust chain and metadata
   * @throws FederationValidationException if no valid trust chain is found for the issuer
   */
  private @NonNull IssuerTrust issuerTrust(final @NonNull EntityID issuer, final @NonNull TrustChain chain,
      final @NonNull EntityTrust entityTrust, final @NonNull Map<EntityID, IssuerTrust> issuers)
      throws FederationValidationException {
    final IssuerTrust known = issuers.get(issuer);
    if (known != null) {
      return known;
    }
    final IssuerTrust trust = this.establishIssuerTrust(issuer, chain.getTrustAnchor(), entityTrust);
    issuers.put(issuer, trust);
    return trust;
  }

  /**
   * Establishes trust in an issuer with a validated trust chain and its resolved metadata.
   *
   * @param issuer the issuer
   * @param subjectTrustAnchor the Trust Anchor of the subject's chain, which is preferred
   * @param entityTrust the trusted entities
   * @return the issuer's trust chain and metadata
   * @throws FederationValidationException if no valid trust chain is found for the issuer
   */
  private @NonNull IssuerTrust establishIssuerTrust(final @NonNull EntityID issuer,
      final @NonNull EntityID subjectTrustAnchor, final @NonNull EntityTrust entityTrust)
      throws FederationValidationException {
    final List<EntityID> trustAnchors = new ArrayList<>();
    trustAnchors.add(subjectTrustAnchor);
    entityTrust.getTrustedEntities().stream()
        .map(TrustedEntity::getEntityId)
        .filter(id -> !id.equals(subjectTrustAnchor))
        .forEach(trustAnchors::add);
    final TrustChainBuildResult result;
    try {
      result = this.builder.build(issuer, TrustChainBuildOptions.of(trustAnchors)
          .withValidation(this.validator, entityTrust));
    }
    catch (final TrustChainException e) {
      throw new Rejection(TrustMarkRejectedEvent.Reason.ISSUER_NOT_TRUSTED,
          "No valid trust chain for the trust mark issuer %s: %s".formatted(issuer, e.getMessage()), e);
    }
    final List<TrustChain> chains = new ArrayList<>(result.getChains());
    chains.sort((a, b) -> Boolean.compare(!a.getTrustAnchor().equals(subjectTrustAnchor),
        !b.getTrustAnchor().equals(subjectTrustAnchor)));
    FederationValidationException failure = null;
    for (final TrustChain issuerChain : chains) {
      try {
        final IssuerTrust trust = new IssuerTrust(issuerChain, this.metadataResolver.resolve(issuerChain));
        log.debug("Trust in the trust mark issuer {} is established through {}", issuer, issuerChain);
        return trust;
      }
      catch (final FederationValidationException e) {
        failure = e;
      }
    }
    throw new Rejection(TrustMarkRejectedEvent.Reason.ISSUER_NOT_TRUSTED,
        "The trust chains of the trust mark issuer %s cannot be resolved: %s"
            .formatted(issuer, Objects.requireNonNull(failure).getMessage()), failure);
  }

  /**
   * Checks that the issuer of a trust mark is accepted, and makes the checks of OpenID Federation 1.0, Section 7.3.
   *
   * @param trustMark the trust mark
   * @param chain the subject's trust chain
   * @param issuer the issuer's trust chain and metadata
   * @param askIssuerPolicy whether the issuer policy is asked; not for an issuer named in the fetch policy
   * @throws FederationException if the trust mark is not valid
   */
  private void verify(final @NonNull TrustMarkJwt trustMark, final @NonNull TrustChain chain,
      final @NonNull IssuerTrust issuer, final boolean askIssuerPolicy) throws FederationException {
    final EntityConfigurationJwt issuerTrustAnchor = issuer.chain().getTrustAnchorConfiguration();
    if (askIssuerPolicy
        && !this.issuerPolicy.isAccepted(trustMark, chain.getTrustAnchorConfiguration(), issuerTrustAnchor)) {
      throw new Rejection(TrustMarkRejectedEvent.Reason.ISSUER_NOT_ACCEPTED,
          "The issuer %s is not accepted for the trust mark type %s"
              .formatted(trustMark.getIssuer(), trustMark.getTrustMarkType()), null);
    }
    final Map<String, TrustMarkOwner> owners = issuerTrustAnchor.getClaimsSet().getTrustMarkOwners();
    this.verifier.verifyTrustMark(trustMark, chain.getSubject(), trustMark.getIssuer(),
        issuer.chain().getSubjectConfiguration().getJwks(),
        owners != null ? owners.get(trustMark.getTrustMarkType()) : null);
  }

  /**
   * Checks the status of a trust mark presented by the subject, if the status policy asks for it.
   *
   * @param trustMark the trust mark
   * @param issuer the issuer's trust chain and metadata
   * @throws FederationException if the status cannot be obtained or is not {@code active}
   */
  private void checkStatus(final @NonNull TrustMarkJwt trustMark, final @NonNull IssuerTrust issuer)
      throws FederationException {
    final Duration maxAge = this.statusPolicy.getMaxStatusAge(trustMark);
    if (maxAge == null) {
      return;
    }
    final TrustMarkStatusResponseJwt response;
    try {
      response = this.status(trustMark, issuer, maxAge);
    }
    catch (final FederationException e) {
      throw new Rejection(TrustMarkRejectedEvent.Reason.STATUS_UNAVAILABLE,
          "The status of the trust mark of type %s from %s could not be obtained: %s"
              .formatted(trustMark.getTrustMarkType(), trustMark.getIssuer(), e.getMessage()), e);
    }
    if (response != null) {
      log.debug("The status of the trust mark of type {} from {} for '{}' is {}", trustMark.getTrustMarkType(),
          trustMark.getIssuer(), trustMark.getSubject(), response.getStatus().value());
    }
    if (response != null && !TrustMarkStatus.ACTIVE.equals(response.getStatus())) {
      throw new Rejection(TrustMarkRejectedEvent.Reason.NOT_ACTIVE,
          "The status of the trust mark of type %s from %s is %s"
              .formatted(trustMark.getTrustMarkType(), trustMark.getIssuer(), response.getStatus().value()), null);
    }
  }

  /**
   * Gets the status of a trust mark at its issuer's status endpoint, for a trust mark that is held outside the
   * collection, for example by a peer registry. A status response from the cache of the federation client is used if
   * it is not older than the given age.
   *
   * @param chain the validated trust chain of the trust mark's subject
   * @param entityTrust the trusted entities of the context, used to establish trust in the issuer
   * @param trustMark the trust mark
   * @param maxAge the longest acceptable age of the status
   * @return the checked status response, or {@code null} if the issuer publishes no status endpoint
   * @throws FederationException if the status cannot be obtained, or the response is not valid
   */
  public @Nullable TrustMarkStatusResponseJwt status(final @NonNull TrustChain chain,
      final @NonNull EntityTrust entityTrust, final @NonNull TrustMarkJwt trustMark, final @NonNull Duration maxAge)
      throws FederationException {
    Objects.requireNonNull(trustMark, "trustMark must not be null");
    Objects.requireNonNull(maxAge, "maxAge must not be null");
    return this.status(trustMark, this.issuerTrust(trustMark.getIssuer(), Objects.requireNonNull(chain,
        "chain must not be null"), Objects.requireNonNull(entityTrust, "entityTrust must not be null"),
        new HashMap<>()), maxAge);
  }

  /**
   * Gets the status of a trust mark, from the cache of the federation client if it is not older than the given age.
   *
   * @param trustMark the trust mark
   * @param issuer the issuer's trust chain and metadata
   * @param maxAge the longest acceptable age of the status
   * @return the checked status response, or {@code null} if the issuer publishes no status endpoint
   * @throws FederationException if the status cannot be obtained, or the response is not valid
   */
  private @Nullable TrustMarkStatusResponseJwt status(final @NonNull TrustMarkJwt trustMark,
      final @NonNull IssuerTrust issuer, final @NonNull Duration maxAge) throws FederationException {
    final EntityConfigurationJwt issuerConfiguration = issuer.chain().getSubjectConfiguration();
    if (lacks(issuerConfiguration, STATUS_ENDPOINT)) {
      log.debug("The trust mark issuer {} publishes no status endpoint, the status of the trust mark of type {} is "
          + "not checked", trustMark.getIssuer(), trustMark.getTrustMarkType());
      return null;
    }
    final TrustMarkStatusResponseJwt response = this.status(issuerConfiguration, trustMark, CacheMode.USE_CACHE);
    if (Duration.between(response.getIssueTime(), this.clockSettings.now()).compareTo(maxAge) > 0) {
      return this.status(issuerConfiguration, trustMark, CacheMode.REFRESH);
    }
    return response;
  }

  /**
   * Gets and checks the status of a trust mark at the status endpoint in the issuer's Entity Configuration.
   *
   * @param issuerConfiguration the Entity Configuration of the issuer, from its validated trust chain
   * @param trustMark the trust mark
   * @param cacheMode the cache mode of the call
   * @return the status response
   * @throws FederationFetchException if the status cannot be obtained
   * @throws FederationValidationException if the status response is not valid
   */
  private @NonNull TrustMarkStatusResponseJwt status(final @NonNull EntityConfigurationJwt issuerConfiguration,
      final @NonNull TrustMarkJwt trustMark, final @NonNull CacheMode cacheMode)
      throws FederationFetchException, FederationValidationException {
    final TrustMarkStatusResponseJwt response;
    try {
      response = this.client.withCacheMode(cacheMode).trustMarkStatus(issuerConfiguration, trustMark);
    }
    catch (final FederationFetchException e) {
      log.warn("The status of the trust mark of type {} from {} for '{}' could not be obtained: {}",
          trustMark.getTrustMarkType(), trustMark.getIssuer(), trustMark.getSubject(), e.getError());
      this.listeners.publish(TrustMarkListener.class,
          () -> new TrustMarkStatusCallFailedEvent(this.clockSettings.now(), trustMark.getSubject(),
              trustMark.getTrustMarkType(), trustMark.getIssuer(), e.getError()),
          TrustMarkListener::onTrustMarkStatusCallFailed);
      throw e;
    }
    if (!trustMark.getIssuer().equals(response.getIssuer())) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "The status response is issued by %s, not by the trust mark issuer %s"
          .formatted(response.getIssuer(), trustMark.getIssuer()));
    }
    if (!trustMark.serialize().equals(response.getTrustMark().serialize())) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "The status response is about another trust mark");
    }
    this.verifier.verify(response, issuerConfiguration.getJwks());
    return response;
  }

  /**
   * Publishes that a trust mark was rejected.
   *
   * @param subject the entity the trust mark is issued to
   * @param type the trust mark type
   * @param issuer the issuer, or {@code null} if the trust mark cannot be read
   * @param fetched whether the trust mark was fetched from the issuer
   * @param failure why it was rejected
   */
  private void rejected(final @NonNull EntityID subject, final @NonNull String type, final @Nullable EntityID issuer,
      final boolean fetched, final @NonNull FederationException failure) {
    final TrustMarkRejectedEvent.Reason reason = failure instanceof final Rejection rejection
        ? rejection.reason
        : TrustMarkRejectedEvent.Reason.INVALID;
    log.info("Rejected the trust mark of type {} for '{}' from {}, {} ({}): {}", type, subject,
        issuer != null ? issuer : "an unknown issuer", fetched ? "fetched" : "presented", reason,
        failure.getMessage());
    this.listeners.publish(TrustMarkListener.class,
        () -> new TrustMarkRejectedEvent(this.clockSettings.now(), subject, type, issuer, fetched, reason,
            failure.getMessage()),
        TrustMarkListener::onTrustMarkRejected);
  }

  /**
   * Tells whether an issuer publishes no endpoint of a kind in the federation entity metadata of its Entity
   * Configuration.
   *
   * @param issuerConfiguration the Entity Configuration of the issuer
   * @param parameter the metadata parameter of the endpoint
   * @return whether the endpoint is missing
   */
  private static boolean lacks(final @NonNull EntityConfigurationJwt issuerConfiguration,
      final @NonNull String parameter) {
    final Map<String, Object> federationEntity =
        issuerConfiguration.getClaimsSet().getMetadata(EntityType.FEDERATION_ENTITY.getValue());
    return federationEntity == null || federationEntity.get(parameter) == null;
  }


  /**
   * The established trust in a trust mark issuer.
   *
   * @param chain the issuer's validated trust chain
   * @param metadata the issuer's resolved metadata
   */
  private record IssuerTrust(@NonNull TrustChain chain, @NonNull ResolvedMetadata metadata) {
  }

  /**
   * A trust mark that is not accepted, with the reason for the event. The error code follows from the reason.
   */
  private static final class Rejection extends FederationValidationException {

    /** For serialization. */
    @Serial
    private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

    /** Why the trust mark is rejected. */
    private final TrustMarkRejectedEvent.Reason reason;

    /**
     * Constructor.
     *
     * @param reason why the trust mark is rejected
     * @param message the message
     * @param cause the cause, or {@code null}
     */
    Rejection(final TrustMarkRejectedEvent.@NonNull Reason reason, final @NonNull String message,
        final @Nullable Throwable cause) {
      super(switch (reason) {
        case ISSUER_NOT_TRUSTED -> TrustErrorCodes.TRUST_MARK_ISSUER_NOT_TRUSTED;
        case ISSUER_NOT_ACCEPTED -> TrustErrorCodes.TRUST_MARK_ISSUER_NOT_ACCEPTED;
        case NOT_ACTIVE -> TrustErrorCodes.TRUST_MARK_NOT_ACTIVE;
        case STATUS_UNAVAILABLE -> TrustErrorCodes.TRUST_MARK_STATUS_UNAVAILABLE;
        case INVALID -> ErrorCodes.INVALID_TRUST_MARK;
      }, message, cause);
      this.reason = reason;
    }
  }

}
