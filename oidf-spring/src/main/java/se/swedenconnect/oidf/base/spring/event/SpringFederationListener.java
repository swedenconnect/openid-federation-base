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
package se.swedenconnect.oidf.base.spring.event;

import org.jspecify.annotations.NonNull;
import org.springframework.context.ApplicationEventPublisher;
import se.swedenconnect.oidf.base.event.CacheEntryUnreadableEvent;
import se.swedenconnect.oidf.base.event.CacheStoreFullEvent;
import se.swedenconnect.oidf.base.event.CacheStoreListener;
import se.swedenconnect.oidf.base.event.EntityConfigurationListener;
import se.swedenconnect.oidf.base.event.EntityConfigurationIssuedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationSigningFailedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationTrustMarkFailedEvent;
import se.swedenconnect.oidf.base.event.EntityKeysChangedEvent;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.event.StaleValueUsedEvent;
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

import java.util.Objects;

/**
 * Hands the events of the federation libraries to Spring, as {@link FederationApplicationEvent}s published with an
 * {@link ApplicationEventPublisher}. It implements every listener interface, and is registered on the
 * {@link se.swedenconnect.oidf.base.event.FederationListeners} with {@code register}.
 * <p>
 * Spring calls its listeners synchronously by default, so they run in the thread that caused the event. A Spring
 * listener that does slow work is made asynchronous with {@code @Async}.
 * </p>
 *
 * @author Martin Lindström
 */
public class SpringFederationListener implements FederationClientListener, CacheStoreListener, TrustChainListener,
    TrustMarkListener, FederationResolverListener, PeerRegistryListener, EntityConfigurationListener {

  /** The publisher. */
  private final ApplicationEventPublisher publisher;

  /**
   * Constructor.
   *
   * @param publisher the Spring event publisher
   */
  public SpringFederationListener(final @NonNull ApplicationEventPublisher publisher) {
    this.publisher = Objects.requireNonNull(publisher, "publisher must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public void onServiceCall(final @NonNull FederationServiceCallEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onStaleValueUsed(final @NonNull StaleValueUsedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onEntityKeysChanged(final @NonNull EntityKeysChangedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onEntityConfigurationIssued(final @NonNull EntityConfigurationIssuedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onEntityConfigurationSigningFailed(final @NonNull EntityConfigurationSigningFailedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onEntityConfigurationTrustMarkFailed(final @NonNull EntityConfigurationTrustMarkFailedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onEntryUnreadable(final @NonNull CacheEntryUnreadableEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onStoreFull(final @NonNull CacheStoreFullEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onTrustChainRejected(final @NonNull TrustChainRejectedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onRequestLimitReached(final @NonNull TrustChainRequestLimitEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onNoTrustChain(final @NonNull NoTrustChainEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onTrustMarkRejected(final @NonNull TrustMarkRejectedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onTrustMarkCallFailed(final @NonNull TrustMarkCallFailedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onTrustMarkStatusCallFailed(final @NonNull TrustMarkStatusCallFailedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onNoTrustMarkIssuer(final @NonNull NoTrustMarkIssuerEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onResolverKeysChanged(final @NonNull ResolverKeysChangedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onResolveResponseRejected(final @NonNull ResolveResponseRejectedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onResolverCallFailed(final @NonNull ResolverCallFailedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onPeerAdded(final @NonNull PeerAddedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onPeerInvalid(final @NonNull PeerInvalidEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onPeerValidAgain(final @NonNull PeerValidAgainEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onPeerRetained(final @NonNull PeerRetainedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onPeerRemoved(final @NonNull PeerRemovedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onPeerUpdated(final @NonNull PeerUpdatedEvent event) {
    this.publish(event);
  }

  /** {@inheritDoc} */
  @Override
  public void onPeerTrustMarkInactive(final @NonNull PeerTrustMarkInactiveEvent event) {
    this.publish(event);
  }

  /**
   * Publishes a federation event to Spring.
   *
   * @param event the event
   */
  private void publish(final @NonNull FederationEvent event) {
    this.publisher.publishEvent(new FederationApplicationEvent<>(event));
  }

}
