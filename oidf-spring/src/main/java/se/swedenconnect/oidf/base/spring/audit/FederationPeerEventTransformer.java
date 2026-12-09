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
package se.swedenconnect.oidf.base.spring.audit;

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.trust.event.PeerAddedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerEvent;
import se.swedenconnect.oidf.base.trust.event.PeerInvalidEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRemovedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRetainedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerTrustMarkInactiveEvent;
import se.swedenconnect.oidf.base.trust.event.PeerValidAgainEvent;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.spring.audit.AuditEventBuilder;
import se.swedenconnect.spring.audit.value.StringAuditValue;

import java.util.List;
import java.util.TreeSet;

/**
 * Transforms the events of a peer registry into {@link FederationAuditTypes#PEER_EVENT} audit events: a peer added,
 * removed, invalid, valid again or retained, and a trust mark of a peer removed after a status check. The root field
 * {@value FederationAuditTypes#PEER_EVENT_FIELD} holds the name of the federation event. The data has the
 * {@code peer} object, and for an invalid peer the {@code error}, for a removed peer the {@code reason}, and for a
 * removed trust mark the {@code trust_mark}.
 *
 * @author Martin Lindström
 */
public class FederationPeerEventTransformer extends AbstractFederationEventTransformer {

  /**
   * Constructor.
   */
  public FederationPeerEventTransformer() {
    super(List.of(PeerAddedEvent.class, PeerRemovedEvent.class, PeerInvalidEvent.class, PeerValidAgainEvent.class,
        PeerRetainedEvent.class, PeerTrustMarkInactiveEvent.class));
  }

  /** {@inheritDoc} */
  @Override
  protected void transform(final @NonNull FederationEvent event, final @NonNull AuditEventBuilder builder) {
    final PeerEvent peerEvent = (PeerEvent) event;
    final PeerRecord record = peerEvent.getRecord();
    builder.type(FederationAuditTypes.PEER_EVENT)
        .rootField(new StringAuditValue(FederationAuditTypes.PEER_EVENT_FIELD, event.getName()))
        .dataField(object("peer",
            "entity_id", record.getEntityId(),
            "entity_type", peerEvent.getEntityType().getValue(),
            "source", record.getSource(),
            "trust_anchor", record.getResolvedEntity() != null
                ? record.getResolvedEntity().getTrustChain().getTrustAnchor()
                : null,
            "trust_mark_types", new TreeSet<>(record.getTrustMarkTypes()),
            "expires_at", record.getExpirationTime()));
    switch (peerEvent) {
      case final PeerInvalidEvent invalid -> builder.dataField(error(invalid.getErrorCode(), invalid.getReason()));
      case final PeerRemovedEvent removed -> builder.dataField(new StringAuditValue("reason", removed.getReason()));
      case final PeerTrustMarkInactiveEvent inactive -> builder.dataField(object("trust_mark",
          "type", inactive.getTrustMark().getTrustMarkType(),
          "issuer", inactive.getTrustMark().getIssuer(),
          "status", inactive.getStatus()));
      default -> {
      }
    }
  }

}
