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

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEvent;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.event.EntityConfigurationIssuedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationSigningFailedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationTrustMarkFailedEvent;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.EntityConfigurationClaimsSet;
import se.swedenconnect.oidf.base.spring.event.FederationApplicationEvent;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;
import se.swedenconnect.oidf.base.trust.event.PeerAddedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerInvalidEvent;
import se.swedenconnect.oidf.base.trust.event.PeerRemovedEvent;
import se.swedenconnect.oidf.base.trust.event.PeerTrustMarkInactiveEvent;
import se.swedenconnect.oidf.base.trust.event.PeerUpdatedEvent;
import se.swedenconnect.oidf.base.trust.event.ResolveResponseRejectedEvent;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedEntity;
import se.swedenconnect.spring.audit.AuditEvent;
import se.swedenconnect.spring.audit.AuditEventContext;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Test cases for the transformers of federation events into audit events.
 *
 * @author Martin Lindström
 */
class FederationEventTransformersTest {

  private static final Instant NOW = Instant.parse("2026-12-09T10:15:30Z");

  private static final EntityID OP = new EntityID("https://op.example.com");

  private static final EntityID TA = new EntityID("https://ta.example.com");

  private static final EntityID TMI = new EntityID("https://tmi.example.com");

  private static final String TYPE = "https://ta.example.com/trust-mark/op";

  private final AuditEventContext context = mock(AuditEventContext.class);

  private final FederationPeerEventTransformer peers = new FederationPeerEventTransformer();

  @Test
  void peerAdded() {
    final AuditEvent audit = this.transform(this.peers, new PeerAddedEvent(NOW, EntityType.OPENID_PROVIDER,
        federationPeer()));

    assertThat(audit.getType()).isEqualTo(FederationAuditTypes.PEER_EVENT.type());
    assertThat(audit.getPrincipal()).isEqualTo(AuditEvent.SYSTEM_PRINCIPAL);
    assertThat(audit.getTimestamp()).isEqualTo(NOW);
    assertThat(audit.getRootFields()).containsExactly(Map.entry(FederationAuditTypes.PEER_EVENT_FIELD,
        PeerAddedEvent.NAME));
    assertThat(audit.getData()).containsOnlyKeys("peer");
    assertThat(object(audit, "peer")).containsExactly(
        Map.entry("entity_id", OP.getValue()),
        Map.entry("entity_type", "openid_provider"),
        Map.entry("source", PeerRecord.FEDERATION_SOURCE),
        Map.entry("trust_anchor", TA.getValue()),
        Map.entry("trust_mark_types", List.of(TYPE)),
        Map.entry("expires_at", NOW.plus(Duration.ofDays(1))));
  }

  @Test
  void peerInvalid() {
    final PeerRecord record = mock(PeerRecord.class);
    when(record.getEntityId()).thenReturn(OP);
    when(record.getSource()).thenReturn("static");
    when(record.getTrustMarkTypes()).thenReturn(Set.of());
    when(record.getErrorCode()).thenReturn(ErrorCodes.FETCH_TIMEOUT);

    final AuditEvent audit = this.transform(this.peers,
        new PeerInvalidEvent(NOW, EntityType.OPENID_PROVIDER, record, "The keys could not be obtained"));
    assertThat(audit.getRootFields()).containsEntry(FederationAuditTypes.PEER_EVENT_FIELD, PeerInvalidEvent.NAME);
    assertThat(audit.getData()).containsOnlyKeys("peer", "error");
    assertThat(object(audit, "peer")).containsOnlyKeys("entity_id", "entity_type", "source", "trust_mark_types");
    assertThat(object(audit, "error")).containsExactly(Map.entry("code", ErrorCodes.FETCH_TIMEOUT),
        Map.entry("message", "The keys could not be obtained"));
  }

  @Test
  void peerRemoved() {
    final AuditEvent audit = this.transform(this.peers,
        new PeerRemovedEvent(NOW, EntityType.OPENID_PROVIDER, federationPeer(), "Expired"));
    assertThat(audit.getData()).containsOnlyKeys("peer", "reason").containsEntry("reason", "Expired");
  }

  @Test
  void peerTrustMarkInactive() {
    final AuditEvent audit = this.transform(this.peers,
        new PeerTrustMarkInactiveEvent(NOW, EntityType.OPENID_PROVIDER, federationPeer(), trustMark(), "revoked"));
    assertThat(audit.getRootFields())
        .containsEntry(FederationAuditTypes.PEER_EVENT_FIELD, PeerTrustMarkInactiveEvent.NAME);
    assertThat(object(audit, "trust_mark")).containsExactly(Map.entry("type", TYPE),
        Map.entry("issuer", TMI.getValue()), Map.entry("status", "revoked"));
  }

  @Test
  void peerUpdatedIsNotAudited() {
    assertThat(this.peers.supports(new FederationApplicationEvent<>(new PeerUpdatedEvent(NOW,
        EntityType.OPENID_PROVIDER, federationPeer(), Set.of(PeerUpdatedEvent.Change.KEYS))))).isFalse();
    assertThat(this.peers.supports(new ApplicationEvent(this) {
    })).isFalse();
    assertThatThrownBy(() -> this.peers.transform(new FederationApplicationEvent<>(
        new EntityConfigurationSigningFailedEvent(NOW, OP, "Failed", ErrorCodes.SIGNING_FAILED, false)),
        this.context)).isInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  void entityConfigurationIssued() throws Exception {
    final EntityConfigurationJwt entityConfiguration = mock(EntityConfigurationJwt.class);
    when(entityConfiguration.getSubject()).thenReturn(OP);
    when(entityConfiguration.getIssueTime()).thenReturn(NOW);
    when(entityConfiguration.getExpirationTime()).thenReturn(NOW.plus(Duration.ofDays(7)));
    when(entityConfiguration.getKeyId()).thenReturn("op-2");
    when(entityConfiguration.getJwks()).thenReturn(new JWKSet(List.of(
        new ECKeyGenerator(Curve.P_256).keyID("op-2").generate().toPublicJWK(),
        new ECKeyGenerator(Curve.P_256).keyID("op-1").generate().toPublicJWK())));
    final EntityConfigurationClaimsSet claims = mock(EntityConfigurationClaimsSet.class);
    when(claims.getAuthorityHints()).thenReturn(List.of(TA));
    when(entityConfiguration.getClaimsSet()).thenReturn(claims);
    final TrustMarkJwt trustMark = trustMark();
    when(entityConfiguration.getTrustMarks()).thenReturn(List.of(trustMark));

    final AuditEvent audit = this.transform(new EntityConfigurationIssuedEventTransformer(),
        new EntityConfigurationIssuedEvent(NOW, entityConfiguration,
            Set.of(EntityConfigurationIssuedEvent.Reason.KEYS_CHANGED,
                EntityConfigurationIssuedEvent.Reason.RENEWAL_DUE)));

    assertThat(audit.getType()).isEqualTo(FederationAuditTypes.ENTITY_CONFIGURATION_ISSUED.type());
    assertThat(audit.getRootFields()).isEmpty();
    assertThat(object(audit, "entity_configuration")).containsExactly(
        Map.entry("entity_id", OP.getValue()),
        Map.entry("issued_at", NOW),
        Map.entry("expires_at", NOW.plus(Duration.ofDays(7))),
        Map.entry("kid", "op-2"),
        Map.entry("key_ids", List.of("op-2", "op-1")),
        Map.entry("authority_hints", List.of(TA.getValue())),
        Map.entry("trust_marks", List.of(Map.of("type", TYPE, "issuer", TMI.getValue()))));
    assertThat(audit.getData().get("reasons")).isEqualTo(List.of("renewal_due", "keys_changed"));
  }

  @Test
  void errors() {
    final FederationErrorEventTransformer transformer = new FederationErrorEventTransformer();

    final AuditEvent signing = this.transform(transformer,
        new EntityConfigurationSigningFailedEvent(NOW, OP, "No active key", ErrorCodes.SIGNING_FAILED, true));
    assertThat(signing.getType()).isEqualTo(FederationAuditTypes.ERROR.type());
    assertThat(signing.getData()).containsOnlyKeys("error", "entity_configuration");
    assertThat(object(signing, "error")).containsExactly(Map.entry("code", ErrorCodes.SIGNING_FAILED),
        Map.entry("message", "No active key"));
    assertThat(object(signing, "entity_configuration")).containsExactly(Map.entry("entity_id", OP.getValue()));

    final AuditEvent trustMark = this.transform(transformer, new EntityConfigurationTrustMarkFailedEvent(NOW, OP,
        TMI, TYPE, FetchError.timeout("Read timed out"), ErrorCodes.FETCH_TIMEOUT, true));
    assertThat(trustMark.getData()).containsOnlyKeys("error", "entity_configuration", "trust_mark");
    assertThat(object(trustMark, "error")).containsExactly(Map.entry("code", ErrorCodes.FETCH_TIMEOUT),
        Map.entry("message", "Read timed out"));
    assertThat(object(trustMark, "trust_mark")).containsExactly(Map.entry("type", TYPE),
        Map.entry("issuer", TMI.getValue()));

    final AuditEvent rejected = this.transform(transformer, new ResolveResponseRejectedEvent(NOW,
        new EntityID("https://resolver.example.com"), OP, TA, ResolveResponseRejectedEvent.Reason.UNKNOWN_KEY,
        "Unknown key", TrustErrorCodes.UNKNOWN_RESOLVER_KEY));
    assertThat(rejected.getData()).containsOnlyKeys("error", "resolve_request");
    assertThat(object(rejected, "error")).containsEntry("code", TrustErrorCodes.UNKNOWN_RESOLVER_KEY);
    assertThat(object(rejected, "resolve_request")).containsExactly(
        Map.entry("resolver", "https://resolver.example.com"), Map.entry("subject", OP.getValue()),
        Map.entry("trust_anchor", TA.getValue()));
  }

  /**
   * Transforms a federation event as it reaches Spring.
   *
   * @param transformer the transformer
   * @param event the federation event
   * @return the audit event
   */
  private AuditEvent transform(final AbstractFederationEventTransformer transformer, final FederationEvent event) {
    final FederationApplicationEvent<FederationEvent> applicationEvent = new FederationApplicationEvent<>(event);
    assertThat(transformer.supports(applicationEvent)).isTrue();
    return transformer.transform(applicationEvent, this.context);
  }

  /**
   * Gets an object of the audit data.
   *
   * @param audit the audit event
   * @param name the name of the object
   * @return the object
   */
  @SuppressWarnings("unchecked")
  private static Map<String, Object> object(final AuditEvent audit, final String name) {
    return (Map<String, Object>) audit.getData().get(name);
  }

  /**
   * Creates a peer from the federation, resolved under the Trust Anchor.
   *
   * @return the record
   */
  private static PeerRecord federationPeer() {
    final TrustChain chain = mock(TrustChain.class);
    when(chain.getTrustAnchor()).thenReturn(TA);
    final ResolvedEntity resolved = mock(ResolvedEntity.class);
    when(resolved.getTrustChain()).thenReturn(chain);
    final PeerRecord record = mock(PeerRecord.class);
    when(record.getEntityId()).thenReturn(OP);
    when(record.getSource()).thenReturn(PeerRecord.FEDERATION_SOURCE);
    when(record.getResolvedEntity()).thenReturn(resolved);
    when(record.getTrustMarkTypes()).thenReturn(Set.of(TYPE));
    when(record.getExpirationTime()).thenReturn(NOW.plus(Duration.ofDays(1)));
    return record;
  }

  /**
   * Creates a trust mark of the type from the issuer.
   *
   * @return the trust mark
   */
  private static TrustMarkJwt trustMark() {
    final TrustMarkJwt trustMark = mock(TrustMarkJwt.class);
    when(trustMark.getTrustMarkType()).thenReturn(TYPE);
    when(trustMark.getIssuer()).thenReturn(TMI);
    return trustMark;
  }

}
