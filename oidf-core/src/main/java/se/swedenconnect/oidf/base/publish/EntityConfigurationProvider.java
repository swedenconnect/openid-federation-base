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
package se.swedenconnect.oidf.base.publish;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.builder.EntityConfigurationBuilder;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.TrustMarkFetcher;
import se.swedenconnect.oidf.base.event.EntityConfigurationListener;
import se.swedenconnect.oidf.base.event.EntityConfigurationIssuedEvent.Reason;
import se.swedenconnect.oidf.base.event.EntityConfigurationIssuedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationSigningFailedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationTrustMarkFailedEvent;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Collectors;

/**
 * Keeps the current signed Entity Configuration of one entity, for publishing at {@code /.well-known/openid-federation}
 * (OpenID Federation 1.0, Section 9) by an {@link EntityConfigurationEndpoint}.
 * <p>
 * The Entity Configuration is built from an {@link EntityConfigurationTemplate}, the trust marks fetched from their
 * issuers, and the published keys of the {@link FederationEntityKeys}, and signed with the keys. It is signed again
 * when it is time (a duration or a factor of the lifetime after {@code iat}), when the template or the keys are
 * replaced, when the published keys or the signing key change, and when a trust mark is added, replaced or left out.
 * </p>
 * <p>
 * Nothing happens between calls. {@link #get()} and {@link #refresh()} do the work that is due, so the Entity
 * Configuration is kept current by the requests to the endpoint, or by a scheduler that calls {@link #refresh()}.
 * {@link #renew()} fetches the trust marks and signs again before it returns, even if nothing is due, for example on
 * an operator's request. {@link #getStatus()} gives the state for monitoring.
 * </p>
 * <p>
 * Planned key rotation follows the keys: a new key that will sign later is published in {@code jwks} at once, and
 * signs from its start (OpenID Federation 1.0, Section 11.2). It should be published at least one Entity
 * Configuration lifetime before it starts signing, so that every entity that has the earlier Entity Configuration
 * knows it. The provider logs when a new signing key has been published for a shorter time.
 * </p>
 * <p>
 * A trust mark is fetched with a {@link TrustMarkFetcher} at the first call, again when its refresh rule says so, and
 * again when it has expired. If a fetch fails, or the trust mark fails the checks, the current trust mark is kept while
 * it is valid, and the fetch is retried after the retry interval. An expired trust mark is never published.
 * </p>
 * <p>
 * One thread does the work that is due. Other callers of {@link #get()} get the current Entity Configuration at once
 * while it is valid, and wait only when there is no valid one.
 * </p>
 *
 * @author Martin Lindström
 */
public class EntityConfigurationProvider {

  /** The default lifetime of a signed Entity Configuration, 7 days. */
  public static final Duration DEFAULT_LIFETIME = Duration.ofDays(7);

  /** The default factor of the lifetime after which the Entity Configuration is signed again, 0.5. */
  public static final double DEFAULT_RENEWAL_FACTOR = 0.5;

  /** The default time before a failed trust mark fetch is retried, 5 minutes. */
  public static final Duration DEFAULT_TRUST_MARK_RETRY_INTERVAL = Duration.ofMinutes(5);

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(EntityConfigurationProvider.class);

  /** The entity identifier. */
  private final EntityID entityId;

  /** The lifetime of a signed Entity Configuration. */
  private final Duration lifetime;

  /** The time after {@code iat} when the Entity Configuration is renewed (signed again). */
  private final Duration renewalAfter;

  /** The trust marks. */
  private final List<TrustMarkHolder> trustMarks;

  /** The time before a failed trust mark fetch is retried. */
  private final Duration trustMarkRetryInterval;

  /** Fetches the trust marks, or {@code null} if there are none. */
  private final @Nullable TrustMarkFetcher trustMarkFetcher;

  /** The listeners. */
  private final FederationListeners listeners;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** Held by the thread that does the work. */
  private final ReentrantLock lock = new ReentrantLock();

  /** When each published key was first seen, guarded by the lock. {@code null} if it was there from the start. */
  private final Map<String, @Nullable Instant> keysFirstSeen = new HashMap<>();

  /** The template. */
  private volatile EntityConfigurationTemplate template;

  /** The keys. */
  private volatile FederationEntityKeys keys;

  /** The current signed Entity Configuration, or {@code null} before the first signing. */
  private volatile @Nullable Signed current;

  /** The failure of the latest signing, or {@code null} if it succeeded. Guarded by the lock. */
  private volatile @Nullable FederationSigningException signingError;

  /** When the latest signing failed, or {@code null} if it succeeded. */
  private volatile @Nullable Instant signingErrorTime;

  /**
   * Constructor.
   *
   * @param template the content of the Entity Configuration
   * @param keys the entity's Federation Entity Keys
   * @param lifetime the lifetime of a signed Entity Configuration, or {@code null} for {@link #DEFAULT_LIFETIME}
   * @param renewalInterval the time after {@code iat} when the Entity Configuration is signed again, or
   *     {@code null}
   * @param renewalFactor the factor of the lifetime, greater than 0 and less than 1, after {@code iat} when the
   *     Entity Configuration is signed again, or {@code null}; if both this and the interval are given, the earlier
   *     time applies, and if neither is given, {@link #DEFAULT_RENEWAL_FACTOR} is used
   * @param trustMarks the trust marks to fetch and include, or {@code null} for none
   * @param trustMarkRetryInterval the time before a failed trust mark fetch is retried, or {@code null} for
   *     {@link #DEFAULT_TRUST_MARK_RETRY_INTERVAL}
   * @param client the federation client that fetches the trust marks, or {@code null} if there are none
   * @param listeners the listeners, of which the provider calls the {@link EntityConfigurationListener}s, or
   *     {@code null} for none
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if a duration is not positive, a factor is out of range, there are trust marks
   *     but no client, or a trust mark type is given twice for the same issuer
   */
  public EntityConfigurationProvider(final @NonNull EntityConfigurationTemplate template,
      final @NonNull FederationEntityKeys keys, final @Nullable Duration lifetime,
      final @Nullable Duration renewalInterval, final @Nullable Double renewalFactor,
      final @Nullable List<EntityConfigurationTrustMark> trustMarks, final @Nullable Duration trustMarkRetryInterval,
      final @Nullable FederationClient client, final @Nullable FederationListeners listeners,
      final @Nullable ClockSettings clockSettings) {
    this.template = Objects.requireNonNull(template, "template must not be null");
    this.keys = Objects.requireNonNull(keys, "keys must not be null");
    this.entityId = template.getEntityId();
    this.lifetime = lifetime != null ? positive(lifetime, "lifetime") : DEFAULT_LIFETIME;
    if (renewalFactor != null && !(renewalFactor > 0 && renewalFactor < 1)) {
      throw new IllegalArgumentException("renewalFactor must be greater than 0 and less than 1");
    }
    final Duration byFactor = renewalFactor != null || renewalInterval == null
        ? multiply(this.lifetime, renewalFactor != null ? renewalFactor : DEFAULT_RENEWAL_FACTOR)
        : null;
    final Duration byInterval = renewalInterval != null ? positive(renewalInterval, "renewalInterval") : null;
    this.renewalAfter = earliest(byInterval, byFactor);
    this.trustMarks = trustMarks != null ? trustMarks.stream().map(TrustMarkHolder::new).toList() : List.of();
    if (this.trustMarks.stream().map(t -> List.of(t.entry.issuer(), t.entry.trustMarkType())).distinct().count()
        != this.trustMarks.size()) {
      throw new IllegalArgumentException("A trust mark type is given twice for the same issuer");
    }
    this.trustMarkRetryInterval = trustMarkRetryInterval != null
        ? positive(trustMarkRetryInterval, "trustMarkRetryInterval")
        : DEFAULT_TRUST_MARK_RETRY_INTERVAL;
    if (!this.trustMarks.isEmpty() && client == null) {
      throw new IllegalArgumentException("A federation client is required for the trust marks");
    }
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    this.trustMarkFetcher = client != null ? new TrustMarkFetcher(client, this.clockSettings) : null;
    this.listeners = listeners != null ? listeners : new FederationListeners();
  }

  /**
   * Creates a builder.
   *
   * @param template the content of the Entity Configuration
   * @param keys the entity's Federation Entity Keys
   * @return the builder
   */
  public static @NonNull Builder builder(final @NonNull EntityConfigurationTemplate template,
      final @NonNull FederationEntityKeys keys) {
    return new Builder(template, keys);
  }

  /**
   * Gets the entity identifier.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Gets the current signed Entity Configuration after doing any work that is due. While there is a valid Entity
   * Configuration, a caller does not wait for work that another thread does, and if signing fails, the valid Entity
   * Configuration is returned.
   *
   * @return the signed Entity Configuration
   * @throws FederationSigningException if there is no valid Entity Configuration and it cannot be signed
   */
  public @NonNull EntityConfigurationJwt get() throws FederationSigningException {
    final Signed signed = this.current;
    if (signed != null && signed.isValid(this.now())) {
      if (this.isDue(this.now(), signed) && this.lock.tryLock()) {
        try {
          this.doWork(this.now(), false);
        }
        finally {
          this.lock.unlock();
        }
      }
      return Objects.requireNonNull(this.current).jwt();
    }
    this.lock.lock();
    try {
      final Instant now = this.now();
      Signed latest = this.current;
      if (latest == null || !latest.isValid(now) || this.isDue(now, latest)) {
        this.doWork(now, false);
        latest = this.current;
      }
      if (latest != null && latest.isValid(now)) {
        return latest.jwt();
      }
      final FederationSigningException error = this.signingError;
      throw error != null
          ? error
          : new FederationSigningException("No valid Entity Configuration for " + this.entityId);
    }
    finally {
      this.lock.unlock();
    }
  }

  /**
   * Does any work that is due, for a scheduler. It returns at once if another thread is doing the work. Failures are
   * logged and published as events.
   */
  public void refresh() {
    if (!this.lock.tryLock()) {
      return;
    }
    try {
      final Instant now = this.now();
      final Signed signed = this.current;
      if (signed == null || !signed.isValid(now) || this.isDue(now, signed)) {
        this.doWork(now, false);
      }
    }
    finally {
      this.lock.unlock();
    }
  }

  /**
   * Renews the Entity Configuration: fetches all trust marks again from their issuers and signs the Entity
   * Configuration again before it returns, even if nothing is due. A trust mark that cannot be fetched is handled as in
   * {@link #refresh()}: the current one is kept while it is valid. Waits if another thread is doing the work. Failures
   * are logged and published as events.
   */
  public void renew() {
    this.lock.lock();
    try {
      log.debug("Renewing the Entity Configuration of {} on request", this.entityId);
      for (final TrustMarkHolder holder : this.trustMarks) {
        holder.nextFetch = null;
      }
      this.doWork(this.now(), true);
    }
    finally {
      this.lock.unlock();
    }
  }

  /**
   * Gets the status of the provider, for monitoring: the current Entity Configuration, the latest signing failure and
   * the state of each trust mark.
   *
   * @return the status
   */
  public @NonNull Status getStatus() {
    final Signed signed = this.current;
    final FederationSigningException error = this.signingError;
    return new Status(signed != null ? signed.jwt() : null, error != null ? error.getMessage() : null,
        this.signingErrorTime,
        this.trustMarks.stream()
            .map(h -> new TrustMarkState(h.entry.issuer(), h.entry.trustMarkType(), h.trustMark, h.lastFetched,
                h.lastFailure, h.lastFailureTime, h.nextFetch))
            .toList());
  }

  /**
   * Replaces the template. The change is published at the next {@link #get()} or {@link #refresh()}.
   *
   * @param template the new template, for the same entity
   * @throws IllegalArgumentException if the template is for another entity
   */
  public void update(final @NonNull EntityConfigurationTemplate template) {
    if (!this.entityId.equals(Objects.requireNonNull(template, "template must not be null").getEntityId())) {
      throw new IllegalArgumentException("The template is for %s, not for %s"
          .formatted(template.getEntityId(), this.entityId));
    }
    this.template = template;
  }

  /**
   * Replaces the keys, for example when a compromised key has been revoked. The change is published at the next
   * {@link #get()} or {@link #refresh()}.
   *
   * @param keys the new keys
   */
  public void update(final @NonNull FederationEntityKeys keys) {
    this.keys = Objects.requireNonNull(keys, "keys must not be null");
  }

  /**
   * Tells whether any work is due: a trust mark to fetch, or a reason to sign again.
   *
   * @param now the current time
   * @param signed the current signed Entity Configuration
   * @return whether work is due
   */
  private boolean isDue(final @NonNull Instant now, final @NonNull Signed signed) {
    return this.trustMarks.stream().anyMatch(t -> t.isFetchDue(now))
        || !this.signingReasons(now, signed, this.template, this.keys, this.publishableTrustMarks(now)).isEmpty();
  }

  /**
   * Does the work that is due: fetches the trust marks that are due, and signs the Entity Configuration again if
   * there is a reason to, or if the renewal is requested. A signing failure is recorded for {@link #get()}. Called
   * with the lock held.
   *
   * @param now the current time
   * @param requested whether the renewal is requested, so that the Entity Configuration is signed again in any case
   */
  private void doWork(final @NonNull Instant now, final boolean requested) {
    this.updateTrustMarks(now);

    final Signed signed = this.current;
    final EntityConfigurationTemplate template = this.template;
    final FederationEntityKeys keys = this.keys;
    final List<TrustMarkJwt> trustMarks = this.publishableTrustMarks(now);
    final Set<Reason> reasons = signed != null
        ? this.signingReasons(now, signed, template, keys, trustMarks)
        : EnumSet.of(Reason.FIRST_SIGNING);
    if (requested) {
      reasons.add(Reason.RENEWAL_REQUESTED);
    }
    if (reasons.isEmpty()) {
      log.trace("Nothing to sign again for the Entity Configuration of {}", this.entityId);
      return;
    }
    log.debug("Signing the Entity Configuration of {} ({})", this.entityId, reasons);

    final EntityConfigurationJwt jwt;
    final JWKSet jwks;
    try {
      jwks = keys.getJwkSet();
      final EntityConfigurationBuilder builder = new EntityConfigurationBuilder(template)
          .jwks(jwks)
          .lifetime(this.lifetime)
          .clockSettings(this.clockSettings);
      trustMarks.forEach(builder::trustMark);
      jwt = new FederationStatementSigner(keys).sign(builder.build());
    }
    catch (final FederationSigningException | RuntimeException e) {
      final boolean lastServed = signed != null && signed.isValid(now);
      if (lastServed) {
        log.warn("Failed to sign the Entity Configuration of {}, the last one is served until {}: {}",
            this.entityId, signed.jwt().getExpirationTime(), e.getMessage(), e);
      }
      else {
        log.error("Failed to sign the Entity Configuration of {}, and there is no valid one to serve: {}",
            this.entityId, e.getMessage(), e);
      }
      this.listeners.publish(EntityConfigurationListener.class,
          () -> new EntityConfigurationSigningFailedEvent(now, this.entityId, String.valueOf(e.getMessage()),
              ErrorCodes.of(e), lastServed),
          EntityConfigurationListener::onEntityConfigurationSigningFailed);
      this.signingError = e instanceof final FederationSigningException fse
          ? fse
          : new FederationSigningException("Failed to sign the Entity Configuration of %s: %s"
              .formatted(this.entityId, e.getMessage()), e);
      this.signingErrorTime = now;
      return;
    }
    this.signingError = null;
    this.signingErrorTime = null;

    this.checkKeyPublication(now, signed, jwks, jwt.getKeyId());
    final Instant iat = jwt.getIssueTime();
    this.current = new Signed(jwt, template, keys, toKeySet(jwks), jwt.getKeyId(),
        trustMarks.stream().map(TrustMarkJwt::serialize).toList(), iat.plus(this.renewalAfter));
    log.info("Signed the Entity Configuration of {}, valid until {} ({})", this.entityId, jwt.getExpirationTime(),
        reasons);
    this.listeners.publish(EntityConfigurationListener.class,
        () -> new EntityConfigurationIssuedEvent(now, jwt, reasons),
        EntityConfigurationListener::onEntityConfigurationIssued);
  }

  /**
   * Gives the reasons to sign the Entity Configuration again.
   *
   * @param now the current time
   * @param signed the current signed Entity Configuration
   * @param template the current template
   * @param keys the current keys
   * @param trustMarks the trust marks to publish now
   * @return the reasons, empty if there are none
   */
  private @NonNull Set<Reason> signingReasons(final @NonNull Instant now, final @NonNull Signed signed,
      final @NonNull EntityConfigurationTemplate template, final @NonNull FederationEntityKeys keys,
      final @NonNull List<TrustMarkJwt> trustMarks) {
    final Set<Reason> reasons = EnumSet.noneOf(Reason.class);
    if (!now.isBefore(signed.renewalAt()) || !signed.isValid(now)) {
      reasons.add(Reason.RENEWAL_DUE);
    }
    if (template != signed.template()) {
      reasons.add(Reason.TEMPLATE_REPLACED);
    }
    if (keys != signed.keys()
        || !Objects.equals(keys.getSigningKeyId(), signed.signingKeyId())
        || !toKeySet(keys.getJwkSet()).equals(signed.publishedKeys())) {
      reasons.add(Reason.KEYS_CHANGED);
    }
    if (!trustMarks.stream().map(TrustMarkJwt::serialize).toList().equals(signed.trustMarks())) {
      reasons.add(Reason.TRUST_MARKS_CHANGED);
    }
    return reasons;
  }

  /**
   * Logs at INFO when a new key signs that has been published for less than one Entity Configuration lifetime, and
   * remembers when each published key was first seen. Called with the lock held.
   *
   * @param now the current time
   * @param signed the Entity Configuration signed before, or {@code null}
   * @param jwks the published keys of the new Entity Configuration
   * @param signingKeyId the key that signed the new Entity Configuration
   */
  private void checkKeyPublication(final @NonNull Instant now, final @Nullable Signed signed,
      final @NonNull JWKSet jwks, final @NonNull String signingKeyId) {
    if (signed != null && !signingKeyId.equals(signed.signingKeyId())) {
      final Instant firstSeen = this.keysFirstSeen.get(signingKeyId);
      if (firstSeen != null || !this.keysFirstSeen.containsKey(signingKeyId)) {
        final Duration published = firstSeen != null ? Duration.between(firstSeen, now) : Duration.ZERO;
        if (published.compareTo(this.lifetime) < 0) {
          log.info("The new signing key {} of {} has been published for {}, less than the Entity Configuration "
              + "lifetime {}; entities with an earlier Entity Configuration may not know it",
              signingKeyId, this.entityId, published, this.lifetime);
        }
      }
    }
    final Set<String> keyIds = jwks.getKeys().stream().map(JWK::getKeyID).filter(Objects::nonNull)
        .collect(Collectors.toSet());
    this.keysFirstSeen.keySet().retainAll(keyIds);
    for (final String keyId : keyIds) {
      if (!this.keysFirstSeen.containsKey(keyId)) {
        this.keysFirstSeen.put(keyId, signed != null ? now : null);
      }
    }
  }

  /**
   * Fetches the trust marks that are due, and drops expired trust marks. Called with the lock held.
   *
   * @param now the current time
   */
  private void updateTrustMarks(final @NonNull Instant now) {
    for (final TrustMarkHolder state : this.trustMarks) {
      final TrustMarkJwt previous = state.trustMark;
      if (previous != null && !isValid(previous, now)) {
        state.trustMark = null;
        if (!state.isFetchDue(now)) {
          log.warn("The trust mark {} from {} for {} has expired and is left out of the Entity Configuration",
              state.entry.trustMarkType(), state.entry.issuer(), this.entityId);
        }
      }
      if (state.isFetchDue(now)) {
        this.fetch(state, now);
      }
    }
  }

  /**
   * Fetches a trust mark. Called with the lock held.
   *
   * @param state the trust mark
   * @param now the current time
   */
  private void fetch(final @NonNull TrustMarkHolder state, final @NonNull Instant now) {
    final EntityConfigurationTrustMark entry = state.entry;
    log.debug("Fetching the trust mark {} from {} for {}", entry.trustMarkType(), entry.issuer(), this.entityId);
    final FetchError error;
    final String errorCode;
    try {
      final TrustMarkJwt trustMark = Objects.requireNonNull(this.trustMarkFetcher)
          .fetch(entry.issuer(), entry.trustMarkType(), this.entityId);
      state.trustMark = trustMark;
      state.lastFetched = now;
      state.lastFailure = null;
      state.lastFailureTime = null;
      state.nextFetch = this.nextFetch(entry, trustMark, now);
      log.debug("Fetched the trust mark {} from {} for {}, fetched again at {}", entry.trustMarkType(),
          entry.issuer(), this.entityId, state.nextFetch);
      return;
    }
    catch (final FederationFetchException e) {
      error = e.getError();
      errorCode = e.getErrorCode();
    }
    catch (final FederationValidationException e) {
      error = FetchError.invalidResponse(e.getMessage());
      errorCode = e.getErrorCode();
    }
    state.nextFetch = now.plus(this.trustMarkRetryInterval);
    state.lastFailure = error;
    state.lastFailureTime = now;
    final boolean kept = state.trustMark != null;
    if (kept) {
      log.warn("Failed to fetch the trust mark {} from {} for {}, the current one is kept: {}",
          entry.trustMarkType(), entry.issuer(), this.entityId, error);
    }
    else {
      log.warn("Failed to fetch the trust mark {} from {} for {}, the Entity Configuration is signed without it: {}",
          entry.trustMarkType(), entry.issuer(), this.entityId, error);
    }
    this.listeners.publish(EntityConfigurationListener.class,
        () -> new EntityConfigurationTrustMarkFailedEvent(now, this.entityId, entry.issuer(),
            entry.trustMarkType(), error, errorCode, kept),
        EntityConfigurationListener::onEntityConfigurationTrustMarkFailed);
  }

  /**
   * Gives the time when a fetched trust mark is fetched again: the earliest of the refresh interval after the fetch,
   * the refresh factor of its lifetime, and its expiration. A time that has already passed gives the retry interval.
   *
   * @param entry the trust mark entry
   * @param trustMark the fetched trust mark
   * @param now the current time
   * @return the time, or {@link Instant#MAX} for never
   */
  private @NonNull Instant nextFetch(final @NonNull EntityConfigurationTrustMark entry,
      final @NonNull TrustMarkJwt trustMark, final @NonNull Instant now) {
    final Instant exp = trustMark.getExpirationTime();
    Instant next = exp != null ? exp : Instant.MAX;
    if (entry.refreshInterval() != null) {
      next = earliest(next, now.plus(entry.refreshInterval()));
    }
    if (entry.refreshFactor() != null && exp != null) {
      final Instant iat = trustMark.getIssueTime();
      next = earliest(next, iat.plus(multiply(Duration.between(iat, exp), entry.refreshFactor())));
    }
    return next.isAfter(now) ? next : now.plus(this.trustMarkRetryInterval);
  }

  /**
   * Gives the trust marks to publish now: the valid ones, in the order of the entries.
   *
   * @param now the current time
   * @return the trust marks
   */
  private @NonNull List<TrustMarkJwt> publishableTrustMarks(final @NonNull Instant now) {
    final List<TrustMarkJwt> result = new ArrayList<>();
    for (final TrustMarkHolder state : this.trustMarks) {
      final TrustMarkJwt trustMark = state.trustMark;
      if (trustMark != null && isValid(trustMark, now)) {
        result.add(trustMark);
      }
    }
    return result;
  }

  /**
   * Gets the current time from the clock.
   *
   * @return the current time
   */
  private @NonNull Instant now() {
    return this.clockSettings.now();
  }

  /**
   * Tells whether a trust mark has not expired.
   *
   * @param trustMark the trust mark
   * @param now the current time
   * @return whether it is valid
   */
  private static boolean isValid(final @NonNull TrustMarkJwt trustMark, final @NonNull Instant now) {
    final Instant exp = trustMark.getExpirationTime();
    return exp == null || now.isBefore(exp);
  }

  /**
   * Gives the published keys as a set of JSON objects, for comparison regardless of order.
   *
   * @param jwks the keys
   * @return the set
   */
  private static @NonNull Set<Map<String, Object>> toKeySet(final @NonNull JWKSet jwks) {
    return jwks.toPublicJWKSet().getKeys().stream().map(JWK::toJSONObject).collect(Collectors.toSet());
  }

  /**
   * Checks that a duration is positive.
   *
   * @param duration the duration
   * @param name the name of the setting, for the error message
   * @return the duration
   * @throws IllegalArgumentException if the duration is not positive
   */
  private static @NonNull Duration positive(final @NonNull Duration duration, final @NonNull String name) {
    if (duration.isNegative() || duration.isZero()) {
      throw new IllegalArgumentException(name + " must be positive");
    }
    return duration;
  }

  /**
   * Multiplies a duration by a factor, in whole seconds.
   *
   * @param duration the duration
   * @param factor the factor
   * @return the product
   */
  private static @NonNull Duration multiply(final @NonNull Duration duration, final double factor) {
    return Duration.ofSeconds((long) (duration.toSeconds() * factor));
  }

  /**
   * Gives the earlier of two durations, of which at least one is given.
   *
   * @param a a duration, or {@code null}
   * @param b a duration, or {@code null}
   * @return the earlier
   */
  private static @NonNull Duration earliest(final @Nullable Duration a, final @Nullable Duration b) {
    if (a == null || b == null) {
      return Objects.requireNonNull(a != null ? a : b);
    }
    return a.compareTo(b) <= 0 ? a : b;
  }

  /**
   * Gives the earlier of two times.
   *
   * @param a a time
   * @param b a time
   * @return the earlier
   */
  private static @NonNull Instant earliest(final @NonNull Instant a, final @NonNull Instant b) {
    return a.isBefore(b) ? a : b;
  }

  /**
   * A signed Entity Configuration and what it was made from.
   *
   * @param jwt the signed Entity Configuration
   * @param template the template it was built from
   * @param keys the keys it was signed with
   * @param publishedKeys the keys in {@code jwks}
   * @param signingKeyId the key that signed it
   * @param trustMarks the trust marks in it, serialized
   * @param renewalAt when it is signed again
   */
  private record Signed(@NonNull EntityConfigurationJwt jwt, @NonNull EntityConfigurationTemplate template,
      @NonNull FederationEntityKeys keys, @NonNull Set<Map<String, Object>> publishedKeys,
      @NonNull String signingKeyId, @NonNull List<String> trustMarks, @NonNull Instant renewalAt) {

    /**
     * Tells whether the Entity Configuration has not expired.
     *
     * @param now the current time
     * @return whether it is valid
     */
    boolean isValid(final @NonNull Instant now) {
      return now.isBefore(this.jwt.getExpirationTime());
    }
  }

  /**
   * The state of one trust mark.
   */
  private static final class TrustMarkHolder {

    /** The entry. */
    private final EntityConfigurationTrustMark entry;

    /** The current trust mark, or {@code null}. */
    private volatile @Nullable TrustMarkJwt trustMark;

    /** When the trust mark is fetched next, or {@code null} for at once. */
    private volatile @Nullable Instant nextFetch;

    /** When the trust mark was last fetched, or {@code null}. */
    private volatile @Nullable Instant lastFetched;

    /** The latest failure, or {@code null} if the latest fetch succeeded. */
    private volatile @Nullable FetchError lastFailure;

    /** When the latest fetch failed, or {@code null}. */
    private volatile @Nullable Instant lastFailureTime;

    /**
     * Constructor.
     *
     * @param entry the entry
     */
    private TrustMarkHolder(final @NonNull EntityConfigurationTrustMark entry) {
      this.entry = Objects.requireNonNull(entry, "trust mark entry must not be null");
    }

    /**
     * Tells whether a fetch is due.
     *
     * @param now the current time
     * @return whether a fetch is due
     */
    private boolean isFetchDue(final @NonNull Instant now) {
      final Instant next = this.nextFetch;
      return next == null || !now.isBefore(next);
    }
  }

  /**
   * The status of a provider, for monitoring.
   *
   * @param entityConfiguration the current signed Entity Configuration, or {@code null} if none has been signed;
   *     it may have expired
   * @param signingFailure the message of the latest signing failure, or {@code null} if the latest signing succeeded
   * @param signingFailureTime when the latest signing failed, or {@code null}
   * @param trustMarks the state of each trust mark, in the order of the entries
   */
  public record Status(@Nullable EntityConfigurationJwt entityConfiguration, @Nullable String signingFailure,
      @Nullable Instant signingFailureTime, @NonNull List<TrustMarkState> trustMarks) {
  }

  /**
   * The state of a trust mark of the Entity Configuration, for monitoring.
   *
   * @param issuer the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param trustMark the current trust mark, or {@code null} if there is none; it may have expired
   * @param lastFetched when the trust mark was last fetched, or {@code null}
   * @param lastFailure the latest failure, or {@code null} if the latest fetch succeeded
   * @param lastFailureTime when the latest fetch failed, or {@code null}
   * @param nextFetch when the trust mark is fetched next, or {@code null} for at the next call
   */
  public record TrustMarkState(@NonNull EntityID issuer, @NonNull String trustMarkType,
      @Nullable TrustMarkJwt trustMark, @Nullable Instant lastFetched, @Nullable FetchError lastFailure,
      @Nullable Instant lastFailureTime, @Nullable Instant nextFetch) {
  }

  /**
   * Builder for {@link EntityConfigurationProvider}.
   */
  public static final class Builder {

    /** The template. */
    private final EntityConfigurationTemplate template;

    /** The keys. */
    private final FederationEntityKeys keys;

    /** The lifetime, or {@code null} for the default. */
    private @Nullable Duration lifetime;

    /** The interval for signing again, or {@code null}. */
    private @Nullable Duration renewalInterval;

    /** The factor for signing again, or {@code null}. */
    private @Nullable Double renewalFactor;

    /** The trust marks. */
    private final List<EntityConfigurationTrustMark> trustMarks = new ArrayList<>();

    /** The retry interval for trust marks, or {@code null} for the default. */
    private @Nullable Duration trustMarkRetryInterval;

    /** The federation client, or {@code null}. */
    private @Nullable FederationClient client;

    /** The listeners, or {@code null}. */
    private @Nullable FederationListeners listeners;

    /** The clock settings, or {@code null} for the default. */
    private @Nullable ClockSettings clockSettings;

    /**
     * Constructor.
     *
     * @param template the template
     * @param keys the keys
     */
    private Builder(final @NonNull EntityConfigurationTemplate template, final @NonNull FederationEntityKeys keys) {
      this.template = Objects.requireNonNull(template, "template must not be null");
      this.keys = Objects.requireNonNull(keys, "keys must not be null");
    }

    /**
     * Sets the lifetime of a signed Entity Configuration. The default is {@link #DEFAULT_LIFETIME}.
     *
     * @param lifetime the lifetime, or {@code null} for the default
     * @return this builder
     */
    public @NonNull Builder lifetime(final @Nullable Duration lifetime) {
      this.lifetime = lifetime;
      return this;
    }

    /**
     * Sets the time after {@code iat} when the Entity Configuration is signed again.
     *
     * @param renewalInterval the time, or {@code null}
     * @return this builder
     */
    public @NonNull Builder renewalInterval(final @Nullable Duration renewalInterval) {
      this.renewalInterval = renewalInterval;
      return this;
    }

    /**
     * Sets the factor of the lifetime after {@code iat} when the Entity Configuration is signed again. If both this
     * and the interval are set, the earlier time applies. If neither is set, {@link #DEFAULT_RENEWAL_FACTOR} is
     * used.
     *
     * @param renewalFactor the factor, greater than 0 and less than 1, or {@code null}
     * @return this builder
     */
    public @NonNull Builder renewalFactor(final @Nullable Double renewalFactor) {
      this.renewalFactor = renewalFactor;
      return this;
    }

    /**
     * Adds a trust mark to fetch and include in the Entity Configuration.
     *
     * @param trustMark the trust mark entry
     * @return this builder
     */
    public @NonNull Builder trustMark(final @NonNull EntityConfigurationTrustMark trustMark) {
      this.trustMarks.add(Objects.requireNonNull(trustMark, "trustMark must not be null"));
      return this;
    }

    /**
     * Sets the time before a failed trust mark fetch is retried. The default is
     * {@link #DEFAULT_TRUST_MARK_RETRY_INTERVAL}.
     *
     * @param trustMarkRetryInterval the time, or {@code null} for the default
     * @return this builder
     */
    public @NonNull Builder trustMarkRetryInterval(final @Nullable Duration trustMarkRetryInterval) {
      this.trustMarkRetryInterval = trustMarkRetryInterval;
      return this;
    }

    /**
     * Sets the federation client that fetches the trust marks. It is required if there are trust marks.
     *
     * @param client the client, or {@code null}
     * @return this builder
     */
    public @NonNull Builder federationClient(final @Nullable FederationClient client) {
      this.client = client;
      return this;
    }

    /**
     * Sets the listeners. The default is none.
     *
     * @param listeners the listeners, or {@code null} for none
     * @return this builder
     */
    public @NonNull Builder listeners(final @Nullable FederationListeners listeners) {
      this.listeners = listeners;
      return this;
    }

    /**
     * Sets the clock settings. The default is {@link ClockSettings#defaults()}.
     *
     * @param clockSettings the clock settings, or {@code null} for the default
     * @return this builder
     */
    public @NonNull Builder clockSettings(final @Nullable ClockSettings clockSettings) {
      this.clockSettings = clockSettings;
      return this;
    }

    /**
     * Builds the provider.
     *
     * @return the provider
     * @throws IllegalArgumentException if the settings are not valid
     */
    public @NonNull EntityConfigurationProvider build() {
      return new EntityConfigurationProvider(this.template, this.keys, this.lifetime, this.renewalInterval,
          this.renewalFactor, this.trustMarks, this.trustMarkRetryInterval, this.client, this.listeners,
          this.clockSettings);
    }
  }

}
