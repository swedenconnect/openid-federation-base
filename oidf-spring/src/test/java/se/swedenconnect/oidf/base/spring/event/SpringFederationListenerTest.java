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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.event.EventListener;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.event.CacheStoreFullEvent;
import se.swedenconnect.oidf.base.event.CacheStoreListener;
import se.swedenconnect.oidf.base.event.EntityConfigurationIssuedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationListener;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.trust.event.PeerAddedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRegistryListener;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Test cases for {@link SpringFederationListener} and {@link FederationApplicationEvent}.
 *
 * @author Martin Lindström
 */
class SpringFederationListenerTest {

  private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

  private static final EntityID RP = new EntityID("https://rp.example.com");

  @Test
  void eventsReachSpringListenersByType() {
    try (final AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext(Receiver.class)) {
      final Receiver receiver = context.getBean(Receiver.class);
      final FederationListeners listeners = new FederationListeners().register(new SpringFederationListener(context));

      final FederationServiceCallEvent call = new FederationServiceCallEvent(NOW, FederationEndpoint.RESOLVE,
          URI.create("https://resolver.example.com/resolve"), null, FederationServiceCallEvent.Outcome.SUCCESS, null,
          Duration.ofMillis(3));
      listeners.publish(FederationClientListener.class, () -> call, FederationClientListener::onServiceCall);
      listeners.publish(CacheStoreListener.class, () -> new CacheStoreFullEvent(NOW, 10),
          CacheStoreListener::onStoreFull);
      final PeerAddedEvent added = new PeerAddedEvent(NOW, EntityType.OPENID_RELYING_PARTY,
          PeerRecord.valid(RP, "static", ResolvedMetadata.of(Map.of()), Set.of(), null));
      listeners.publish(PeerRegistryListener.class, () -> added, PeerRegistryListener::onPeerAdded);
      listeners.publish(EntityConfigurationListener.class,
          () -> new EntityConfigurationIssuedEvent(NOW, mock(EntityConfigurationJwt.class),
              Set.of(EntityConfigurationIssuedEvent.Reason.FIRST_SIGNING)),
          EntityConfigurationListener::onEntityConfigurationIssued);

      assertThat(receiver.calls).containsExactly(call);
      assertThat(receiver.peerEvents).containsExactly(added);
      assertThat(receiver.all).extracting(FederationEvent::getName).containsExactly(FederationServiceCallEvent.NAME,
          CacheStoreFullEvent.NAME, PeerAddedEvent.NAME, EntityConfigurationIssuedEvent.NAME);
    }
  }

  @Test
  void applicationEvent() {
    final CacheStoreFullEvent event = new CacheStoreFullEvent(NOW, 10);
    final FederationApplicationEvent<CacheStoreFullEvent> applicationEvent = new FederationApplicationEvent<>(event);
    assertThat(applicationEvent.getEvent()).isSameAs(event);
    assertThat(applicationEvent.getResolvableType().getGeneric(0).resolve()).isEqualTo(CacheStoreFullEvent.class);
  }

  /**
   * A Spring bean with listeners for some of the events.
   */
  static class Receiver {

    final List<FederationServiceCallEvent> calls = new ArrayList<>();

    final List<PeerEvent> peerEvents = new ArrayList<>();

    final List<FederationEvent> all = new ArrayList<>();

    @EventListener
    void onCall(final FederationApplicationEvent<FederationServiceCallEvent> event) {
      this.calls.add(event.getEvent());
    }

    @EventListener
    void onPeer(final FederationApplicationEvent<? extends PeerEvent> event) {
      this.peerEvents.add(event.getEvent());
    }

    @EventListener
    void onAny(final FederationApplicationEvent<?> event) {
      this.all.add(event.getEvent());
    }
  }

}
