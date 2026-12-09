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

import com.nimbusds.jose.jwk.JWK;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.event.EntityConfigurationIssuedEvent;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.spring.audit.AuditEventBuilder;
import se.swedenconnect.spring.audit.value.ListAuditValue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Transforms an {@link EntityConfigurationIssuedEvent} into a {@link FederationAuditTypes#ENTITY_CONFIGURATION_ISSUED}
 * audit event. The data has the {@code entity_configuration} object, with the entity identifier, {@code iat},
 * {@code exp}, the signing key, the published keys, the authority hints and the trust marks, and the {@code reasons}
 * why it was issued. The metadata is left out.
 *
 * @author Martin Lindström
 */
public class EntityConfigurationIssuedEventTransformer extends AbstractFederationEventTransformer {

  /**
   * Constructor.
   */
  public EntityConfigurationIssuedEventTransformer() {
    super(List.of(EntityConfigurationIssuedEvent.class));
  }

  /** {@inheritDoc} */
  @Override
  protected void transform(final @NonNull FederationEvent event, final @NonNull AuditEventBuilder builder) {
    final EntityConfigurationIssuedEvent issued = (EntityConfigurationIssuedEvent) event;
    final EntityConfigurationJwt entityConfiguration = issued.getEntityConfiguration();
    builder.type(FederationAuditTypes.ENTITY_CONFIGURATION_ISSUED)
        .dataField(object("entity_configuration",
            "entity_id", entityConfiguration.getSubject(),
            "issued_at", entityConfiguration.getIssueTime(),
            "expires_at", entityConfiguration.getExpirationTime(),
            "kid", entityConfiguration.getKeyId(),
            "key_ids", entityConfiguration.getJwks().getKeys().stream().map(JWK::getKeyID).filter(Objects::nonNull)
                .toList(),
            "authority_hints", entityConfiguration.getClaimsSet().getAuthorityHints(),
            "trust_marks", trustMarks(entityConfiguration.getTrustMarks())))
        .dataField(new ListAuditValue("reasons",
            issued.getReasons().stream().map(r -> r.name().toLowerCase(Locale.ROOT)).toList()));
  }

  /**
   * Gives the trust marks of the Entity Configuration, each with its type and issuer.
   *
   * @param trustMarks the trust marks, or {@code null}
   * @return the trust marks, or {@code null} if there are none
   */
  private static @Nullable List<Map<String, String>> trustMarks(final @Nullable List<TrustMarkJwt> trustMarks) {
    if (trustMarks == null || trustMarks.isEmpty()) {
      return null;
    }
    return trustMarks.stream()
        .map(t -> {
          final Map<String, String> trustMark = new LinkedHashMap<>();
          trustMark.put("type", t.getTrustMarkType());
          trustMark.put("issuer", t.getIssuer().getValue());
          return trustMark;
        })
        .toList();
  }

}
