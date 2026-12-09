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
import se.swedenconnect.oidf.base.event.EntityConfigurationSigningFailedEvent;
import se.swedenconnect.oidf.base.event.EntityConfigurationTrustMarkFailedEvent;
import se.swedenconnect.oidf.base.event.FederationEvent;
import se.swedenconnect.oidf.base.trust.event.ResolveResponseRejectedEvent;
import se.swedenconnect.spring.audit.AuditEventBuilder;

import java.util.List;

/**
 * Transforms the federation errors into {@link FederationAuditTypes#ERROR} audit events: an Entity Configuration that
 * could not be signed, a trust mark for an Entity Configuration that could not be fetched or failed the checks, and a
 * rejected resolve response. The data has the {@code error} object with the error code and the message, and the
 * objects the error concerns: {@code entity_configuration}, {@code trust_mark} or {@code resolve_request}.
 *
 * @author Martin Lindström
 */
public class FederationErrorEventTransformer extends AbstractFederationEventTransformer {

  /**
   * Constructor.
   */
  public FederationErrorEventTransformer() {
    super(List.of(EntityConfigurationSigningFailedEvent.class, EntityConfigurationTrustMarkFailedEvent.class,
        ResolveResponseRejectedEvent.class));
  }

  /** {@inheritDoc} */
  @Override
  protected void transform(final @NonNull FederationEvent event, final @NonNull AuditEventBuilder builder) {
    builder.type(FederationAuditTypes.ERROR);
    switch (event) {
      case final EntityConfigurationSigningFailedEvent failed -> builder
          .dataField(error(failed.getErrorCode(), failed.getError()))
          .dataField(object("entity_configuration", "entity_id", failed.getEntityId()));
      case final EntityConfigurationTrustMarkFailedEvent failed -> builder
          .dataField(error(failed.getErrorCode(), failed.getError().message()))
          .dataField(object("entity_configuration", "entity_id", failed.getEntityId()))
          .dataField(object("trust_mark", "type", failed.getTrustMarkType(), "issuer", failed.getIssuer()));
      case final ResolveResponseRejectedEvent rejected -> builder
          .dataField(error(rejected.getErrorCode(), rejected.getMessage()))
          .dataField(object("resolve_request",
              "resolver", rejected.getResolver(),
              "subject", rejected.getSubject(),
              "trust_anchor", rejected.getTrustAnchor()));
      default -> throw new IllegalStateException("Unsupported event: " + event.getName());
    }
  }

}
