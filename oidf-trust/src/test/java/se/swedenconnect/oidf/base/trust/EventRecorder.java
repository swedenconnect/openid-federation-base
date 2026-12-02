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

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.trust.event.FederationResolverListener;
import se.swedenconnect.oidf.base.trust.event.NoTrustChainEvent;
import se.swedenconnect.oidf.base.trust.event.NoTrustMarkIssuerEvent;
import se.swedenconnect.oidf.base.trust.event.PeerAddedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerInvalidEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRegistryListener;
import se.swedenconnect.oidf.base.trust.event.PeerRemovedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRetainedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerTrustMarkInactiveEvent;
import se.swedenconnect.oidf.base.trust.event.PeerUpdatedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerValidAgainEvent;
import se.swedenconnect.oidf.base.trust.event.ResolveResponseRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.ResolverCallFailedEvent;
import se.swedenconnect.oidf.base.trust.event.ResolverKeysChangedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustChainListener;
import se.swedenconnect.oidf.base.trust.event.TrustChainRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustChainRequestLimitEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkCallFailedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkListener;
import se.swedenconnect.oidf.base.trust.event.TrustMarkRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkStatusCallFailedEvent;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Records the events of the trust chains, trust marks, federation resolvers and the peer registry, for the tests.
 *
 * @author Martin Lindström
 */
public class EventRecorder
    implements TrustChainListener, TrustMarkListener, FederationResolverListener, PeerRegistryListener {

  /** The events, in the order they came. */
  private final List<FederationEvent> events = new CopyOnWriteArrayList<>();

  /**
   * Gives a holder with this recorder registered.
   */
  public FederationListeners listeners() {
    return new FederationListeners().register(this);
  }

  /**
   * Gives the events of a type.
   */
  public <E extends FederationEvent> List<E> of(final Class<E> type) {
    return this.events.stream().filter(type::isInstance).map(type::cast).toList();
  }

  /**
   * Records an event.
   */
  public void record(final FederationEvent event) {
    this.events.add(event);
  }

  @Override
  public void onTrustChainRejected(final @NonNull TrustChainRejectedEvent event) {
    this.record(event);
  }

  @Override
  public void onRequestLimitReached(final @NonNull TrustChainRequestLimitEvent event) {
    this.record(event);
  }

  @Override
  public void onNoTrustChain(final @NonNull NoTrustChainEvent event) {
    this.record(event);
  }

  @Override
  public void onTrustMarkRejected(final @NonNull TrustMarkRejectedEvent event) {
    this.record(event);
  }

  @Override
  public void onTrustMarkCallFailed(final @NonNull TrustMarkCallFailedEvent event) {
    this.record(event);
  }

  @Override
  public void onTrustMarkStatusCallFailed(final @NonNull TrustMarkStatusCallFailedEvent event) {
    this.record(event);
  }

  @Override
  public void onNoTrustMarkIssuer(final @NonNull NoTrustMarkIssuerEvent event) {
    this.record(event);
  }

  @Override
  public void onResolverKeysChanged(final @NonNull ResolverKeysChangedEvent event) {
    this.record(event);
  }

  @Override
  public void onResolveResponseRejected(final @NonNull ResolveResponseRejectedEvent event) {
    this.record(event);
  }

  @Override
  public void onResolverCallFailed(final @NonNull ResolverCallFailedEvent event) {
    this.record(event);
  }

  @Override
  public void onPeerAdded(final @NonNull PeerAddedEvent event) {
    this.record(event);
  }

  @Override
  public void onPeerInvalid(final @NonNull PeerInvalidEvent event) {
    this.record(event);
  }

  @Override
  public void onPeerValidAgain(final @NonNull PeerValidAgainEvent event) {
    this.record(event);
  }

  @Override
  public void onPeerRetained(final @NonNull PeerRetainedEvent event) {
    this.record(event);
  }

  @Override
  public void onPeerRemoved(final @NonNull PeerRemovedEvent event) {
    this.record(event);
  }

  @Override
  public void onPeerUpdated(final @NonNull PeerUpdatedEvent event) {
    this.record(event);
  }

  @Override
  public void onPeerTrustMarkInactive(final @NonNull PeerTrustMarkInactiveEvent event) {
    this.record(event);
  }

}
