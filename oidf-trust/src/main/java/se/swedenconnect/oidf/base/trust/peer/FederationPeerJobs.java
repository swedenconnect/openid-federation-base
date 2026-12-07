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
package se.swedenconnect.oidf.base.trust.peer;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkStatus;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.peer.discovery.PeerDiscovery;
import se.swedenconnect.oidf.base.trust.peer.discovery.PeerDiscoveryResult;
import se.swedenconnect.oidf.base.trust.peer.store.PeerJobLock;
import se.swedenconnect.oidf.base.trust.peer.store.PeerUpdate;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkCollector;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkStatusPolicy;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

/**
 * The background jobs of a {@link FederationPeerSource}: renewal, discovery, trust mark status checks and applying
 * the plugins again. The library starts no threads; the application schedules the jobs, for example with Spring's
 * scheduling support.
 * <p>
 * Each job runs on one node at a time, under the {@link PeerJobLock} of the store. A job that finds the lock held by
 * another node returns at once. The lease of the lock is extended while the job runs, and a job that loses its lock
 * stops. Work for a single request, such as a lookup, takes no lock.
 * </p>
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public class FederationPeerJobs<D> {

  /** The name of the renewal job. */
  public static final String RENEWAL = "peer-renewal";

  /** The name of the discovery job. */
  public static final String DISCOVERY = "peer-discovery";

  /** The name of the trust mark status job. */
  public static final String TRUST_MARK_STATUS = "peer-trust-mark-status";

  /** The name of the job that applies the plugins again. */
  public static final String PLUGINS = "peer-plugins";

  /** The default lease time of the job lock: 10 minutes. */
  public static final Duration DEFAULT_LEASE_TIME = Duration.ofMinutes(10);

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(FederationPeerJobs.class);

  /** The source. */
  private final FederationPeerSource<D> source;

  /** The update strategy. */
  private final PeerUpdateStrategy updateStrategy;

  /** The discoveries. */
  private final List<PeerDiscovery> discoveries;

  /** The trust mark status policy. */
  private final TrustMarkStatusPolicy statusPolicy;

  /** The lease time of the job lock. */
  private final Duration leaseTime;

  /** The latest run of each job that ran on this node, by job name. */
  private final Map<String, LatestRun> latestRuns = new ConcurrentHashMap<>();

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param source the federation source
   * @param updateStrategy decides which peers the renewal resolves again, or {@code null} for
   *     {@link PeerUpdateStrategy#defaultStrategy()}
   * @param discoveries the discoveries, or {@code null} for none
   * @param statusPolicy decides how old the status of a held trust mark may be, or {@code null} for
   *     {@link TrustMarkStatusPolicy#defaultPolicy()}
   * @param leaseTime the lease time of the job lock, or {@code null} for {@link #DEFAULT_LEASE_TIME}
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if the lease time is not positive
   */
  public FederationPeerJobs(final @NonNull FederationPeerSource<D> source,
      final @Nullable PeerUpdateStrategy updateStrategy, final @Nullable List<PeerDiscovery> discoveries,
      final @Nullable TrustMarkStatusPolicy statusPolicy, final @Nullable Duration leaseTime,
      final @Nullable ClockSettings clockSettings) {
    this.source = Objects.requireNonNull(source, "source must not be null");
    this.updateStrategy = updateStrategy != null ? updateStrategy : PeerUpdateStrategy.defaultStrategy();
    this.discoveries = discoveries != null ? List.copyOf(discoveries) : List.of();
    this.statusPolicy = statusPolicy != null ? statusPolicy : TrustMarkStatusPolicy.defaultPolicy();
    this.leaseTime = leaseTime != null ? leaseTime : DEFAULT_LEASE_TIME;
    if (this.leaseTime.isNegative() || this.leaseTime.isZero()) {
      throw new IllegalArgumentException("leaseTime must be positive");
    }
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Gets the latest run of each job that has run on this node, for monitoring. A job that did not run because another
   * node held its lock is not counted.
   *
   * @return the latest runs, by job name
   */
  public @NonNull Map<String, LatestRun> getLatestRuns() {
    return Map.copyOf(this.latestRuns);
  }

  /**
   * Renews the federation peers: resolves again the valid and invalid peers that have expired, whose recheck time
   * has passed, or that the update strategy finds due, and removes the records that can no longer be used. A failed
   * resolution leaves the record as it was. The trust marks that were fetched outside resolution are fetched again when
   * half of their lifetime has passed.
   *
   * @return the result
   */
  public @NonNull PeerJobResult renew() {
    return this.run(RENEWAL, run -> {
      final Instant now = this.clockSettings.now();
      for (final EntityID entityId : this.source.getStore().getEntityIds()) {
        if (run.stopped()) {
          return false;
        }
        run.processed++;
        final PeerRecord<D> peer = this.source.getStore().get(entityId);
        if (peer == null) {
          this.source.removeExpired(entityId);
          run.removed++;
          continue;
        }
        if (!isHeldFederationPeer(peer)) {
          continue;
        }
        final int changedBefore = run.changed;
        final boolean due = this.isDue(peer, now);
        log.trace("The {} job of the peer registry ({}): {} is {}", RENEWAL, this.source.getEntityType().getValue(),
            entityId, due ? "due and resolved again" : "not due");
        if (due) {
          this.resolve(run, entityId, knownPath(peer));
        }
        try {
          if (this.source.renewFetchedTrustMarks(entityId) && run.changed == changedBefore) {
            run.changed++;
          }
        }
        catch (final PeerRegistryException e) {
          run.failed++;
        }
      }
      return true;
    });
  }

  /**
   * Runs the discoveries, and resolves the entities found that are not held. When every discovery is complete, the
   * valid and invalid peers that no discovery found are resolved again, so that a peer that has left the federation
   * is noticed; a peer is never removed only because it is not listed. The discovered peers that are held are renewed
   * by the renewal.
   *
   * @return the result, complete only if every discovery was complete
   */
  public @NonNull PeerJobResult discover() {
    return this.run(DISCOVERY, run -> {
      final Set<EntityID> found = new HashSet<>();
      boolean complete = true;
      for (final PeerDiscovery discovery : this.discoveries) {
        final PeerDiscoveryResult result = Objects.requireNonNull(discovery.discover(), "A discovery returned null");
        found.addAll(result.getEntityIds());
        complete &= result.isComplete();
      }
      log.debug("The {} job of the peer registry ({}): the discoveries found {} entities{}", DISCOVERY,
          this.source.getEntityType().getValue(), found.size(), complete ? "" : ", but not all");
      for (final EntityID entityId : found) {
        if (run.stopped()) {
          return false;
        }
        run.processed++;
        if (this.source.getStore().get(entityId) == null) {
          log.trace("The {} job of the peer registry ({}): {} is new and is resolved", DISCOVERY,
              this.source.getEntityType().getValue(), entityId);
          this.resolve(run, entityId, null);
        }
      }
      if (!complete) {
        log.debug("A discovery was incomplete, so the peers that were not found are not resolved again");
        return false;
      }
      for (final EntityID entityId : this.source.getStore().getEntityIds()) {
        if (found.contains(entityId)) {
          continue;
        }
        if (run.stopped()) {
          return false;
        }
        final PeerRecord<D> peer = this.source.getStore().get(entityId);
        if (peer != null && isHeldFederationPeer(peer)) {
          run.processed++;
          log.debug("{} was not found by the discoveries, and is resolved again", entityId);
          this.resolve(run, entityId, knownPath(peer));
        }
      }
      return true;
    });
  }

  /**
   * Checks the status of the trust marks held by the valid and invalid peers, as the status policy decides. A trust
   * mark whose status is not {@code active}, or that has expired, is removed. A status that cannot be obtained keeps
   * the trust mark until the next check.
   *
   * @return the result
   * @throws IllegalStateException if the source has no trust mark collector
   */
  public @NonNull PeerJobResult checkTrustMarkStatus() {
    final TrustMarkCollector collector = this.source.getTrustMarkCollector();
    if (collector == null) {
      throw new IllegalStateException("No trust mark collector is configured, so trust mark status cannot be checked");
    }
    return this.run(TRUST_MARK_STATUS, run -> {
      for (final EntityID entityId : this.source.getStore().getEntityIds()) {
        if (run.stopped()) {
          return false;
        }
        final PeerRecord<D> peer = this.source.getStore().get(entityId);
        if (peer != null && isHeldFederationPeer(peer) && !peer.getTrustMarks().isEmpty()) {
          run.processed++;
          log.trace("The {} job of the peer registry ({}): checking the trust marks of {}", TRUST_MARK_STATUS,
              this.source.getEntityType().getValue(), entityId);
          this.checkStatus(run, collector, peer);
        }
      }
      return true;
    });
  }

  /**
   * Applies the plugins, the resolution of the keys, the filter and the validator again to the valid and invalid peers,
   * without resolving them, for example after the configuration of a plugin has changed.
   *
   * @return the result
   */
  public @NonNull PeerJobResult applyPlugins() {
    return this.run(PLUGINS, run -> {
      for (final EntityID entityId : this.source.getStore().getEntityIds()) {
        if (run.stopped()) {
          return false;
        }
        run.processed++;
        log.trace("The {} job of the peer registry ({}): applying the plugins to {}", PLUGINS,
            this.source.getEntityType().getValue(), entityId);
        if (this.source.reevaluate(entityId)) {
          run.changed++;
        }
      }
      return true;
    });
  }

  /**
   * Checks the status of the trust marks of a peer, and stores the outcome.
   *
   * @param run the run
   * @param collector the trust mark collector
   * @param peer the peer
   */
  private void checkStatus(final @NonNull Run run, final @NonNull TrustMarkCollector collector,
      final @NonNull PeerRecord<D> peer) {
    final Instant now = this.clockSettings.now();
    final TrustChain chain = Objects.requireNonNull(peer.getResolvedEntity()).getTrustChain();
    final Set<String> dropped = new HashSet<>();
    final Map<String, Instant> statusTimes = new HashMap<>();
    final Map<HeldTrustMark, String> inactive = new HashMap<>();
    boolean failure = false;
    for (final HeldTrustMark held : peer.getTrustMarks()) {
      final String serialized = held.getTrustMark().serialize();
      if (held.isExpired(now)) {
        dropped.add(serialized);
        continue;
      }
      final Duration maxAge = this.statusPolicy.getMaxStatusAge(held.getTrustMark());
      if (maxAge == null || held.getStatusTime() != null && now.isBefore(held.getStatusTime().plus(maxAge))) {
        continue;
      }
      try {
        final TrustMarkStatusResponseJwt response =
            collector.status(chain, this.source.getEntityTrust(), held.getTrustMark(), maxAge);
        if (response == null) {
          statusTimes.put(serialized, now);
        }
        else if (TrustMarkStatus.ACTIVE.equals(response.getStatus())) {
          statusTimes.put(serialized, response.getIssueTime());
        }
        else {
          dropped.add(serialized);
          inactive.put(held, response.getStatus().value());
        }
      }
      catch (final FederationException e) {
        log.debug("The status of the trust mark of type {} held by {} could not be checked: {}",
            held.getTrustMarkType(), peer.getEntityId(), e.getMessage());
        failure = true;
      }
    }
    if (failure) {
      run.failed++;
    }
    if (dropped.isEmpty() && statusTimes.isEmpty()) {
      return;
    }
    final PeerUpdate<D> update = this.source.updateRecord(peer.getEntityId(), current -> {
      if (current == null || !isHeldFederationPeer(current)) {
        return current;
      }
      final List<HeldTrustMark> trustMarks = new ArrayList<>();
      for (final HeldTrustMark held : current.getTrustMarks()) {
        final String serialized = held.getTrustMark().serialize();
        if (!dropped.contains(serialized)) {
          final Instant statusTime = statusTimes.get(serialized);
          trustMarks.add(statusTime != null ? held.withStatusTime(statusTime) : held);
        }
      }
      return current.withTrustMarks(trustMarks, current.getMissingTrustMarkTypes());
    });
    inactive.forEach((held, status) -> this.source.trustMarkInactive(update, held.getTrustMark(), status));
    if (!dropped.isEmpty()) {
      run.changed++;
    }
  }

  /**
   * Resolves a peer, and counts the outcome.
   *
   * @param run the run
   * @param entityId the entity identifier
   * @param knownPath a known path, or {@code null}
   */
  private void resolve(final @NonNull Run run, final @NonNull EntityID entityId,
      final @Nullable List<EntityID> knownPath) {
    try {
      this.source.resolve(entityId, knownPath);
      run.changed++;
    }
    catch (final PeerRegistryException e) {
      log.debug("A job of the peer registry ({}) could not resolve {}: {}", this.source.getEntityType().getValue(),
          entityId, e.getMessage());
      run.failed++;
    }
  }

  /**
   * Tells whether a held peer is to be resolved again.
   *
   * @param peer the peer
   * @param now the current time
   * @return whether the peer is due
   */
  private boolean isDue(final @NonNull PeerRecord<D> peer, final @NonNull Instant now) {
    return peer.getExpirationTime() != null && !now.isBefore(peer.getExpirationTime())
        || peer.getRecheckTime() != null && !now.isBefore(peer.getRecheckTime())
        || this.updateStrategy.isDue(peer, now);
  }

  /**
   * Runs a job under the job lock.
   *
   * @param job the name of the job
   * @param work the work, which tells whether it went through all of it
   * @return the result
   */
  private @NonNull PeerJobResult run(final @NonNull String job, final @NonNull Predicate<Run> work) {
    final PeerJobLock.Lease lease = this.source.getStore().getJobLock().tryAcquire(job, this.leaseTime);
    if (lease == null) {
      log.debug("The {} job of the peer registry ({}) is not run, another node holds its lock", job,
          this.source.getEntityType().getValue());
      return new PeerJobResult(job, false, false, 0, 0, 0, 0);
    }
    try (lease) {
      log.debug("Running the {} job of the peer registry ({})", job, this.source.getEntityType().getValue());
      final Run run = new Run(lease);
      final boolean complete = work.test(run);
      this.source.getStore().flush();
      final PeerJobResult result = new PeerJobResult(job, true, complete && !run.lost, run.processed, run.changed,
          run.removed, run.failed);
      this.latestRuns.put(job, new LatestRun(result, this.clockSettings.now()));
      log.debug("The {} job of the peer registry ({}) is done: {}", job, this.source.getEntityType().getValue(),
          result);
      return result;
    }
  }

  /**
   * Tells whether a record is a valid or invalid federation peer.
   *
   * @param peer the record
   * @return whether it is
   */
  private static boolean isHeldFederationPeer(final @NonNull PeerRecord<?> peer) {
    return peer.getResolvedEntity() != null
        && (peer.getState() == PeerState.VALID || peer.getState() == PeerState.INVALID);
  }

  /**
   * Gives the path of a peer's trust chain from the Trust Anchor down to the peer's immediate superior.
   *
   * @param peer the peer
   * @return the path
   */
  private static @NonNull List<EntityID> knownPath(final @NonNull PeerRecord<?> peer) {
    final TrustChain chain = Objects.requireNonNull(peer.getResolvedEntity()).getTrustChain();
    final List<EntityID> path = new ArrayList<>();
    path.add(chain.getTrustAnchor());
    path.addAll(chain.getIntermediates().reversed());
    return path;
  }

  /**
   * The latest run of a job.
   *
   * @param result the result
   * @param time when the run finished
   */
  public record LatestRun(@NonNull PeerJobResult result, @NonNull Instant time) {
  }

  /**
   * A run of a job: the lease of its lock and its counts.
   */
  private final class Run {

    /** The lease. */
    private final PeerJobLock.Lease lease;

    /** When the lease was last extended. */
    private Instant extended;

    /** Whether the lock was lost. */
    private boolean lost;

    /** The number of peers looked at. */
    private int processed;

    /** The number of peers changed. */
    private int changed;

    /** The number of records removed. */
    private int removed;

    /** The number of peers that could not be handled. */
    private int failed;

    /**
     * Constructor.
     *
     * @param lease the lease
     */
    private Run(final PeerJobLock.@NonNull Lease lease) {
      this.lease = lease;
      this.extended = FederationPeerJobs.this.clockSettings.now();
    }

    /**
     * Tells whether the job must stop because it lost its lock, and extends the lease when half of it has passed.
     *
     * @return whether the job must stop
     */
    private boolean stopped() {
      if (this.lost) {
        return true;
      }
      final Instant now = FederationPeerJobs.this.clockSettings.now();
      if (!now.isBefore(this.extended.plus(FederationPeerJobs.this.leaseTime.dividedBy(2)))) {
        if (!this.lease.extend()) {
          log.warn("A background job of the peer registry lost its lock, and stops");
          this.lost = true;
          return true;
        }
        this.extended = now;
      }
      return false;
    }
  }

}
