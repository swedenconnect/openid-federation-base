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

import se.swedenconnect.spring.audit.AuditType;

/**
 * The audit types of the federation audit events.
 *
 * @author Martin Lindström
 */
public final class FederationAuditTypes {

  /**
   * A peer registry added, removed or retained a peer, found it invalid or valid again, or removed a trust mark of it.
   * The root field {@value #PEER_EVENT_FIELD} holds the name of the federation event.
   */
  public static final AuditType PEER_EVENT = AuditType.of("federation_peer_event");

  /** The application issued one of its Entity Configurations. */
  public static final AuditType ENTITY_CONFIGURATION_ISSUED = AuditType.of("federation_entity_configuration_issued");

  /**
   * A federation error: an Entity Configuration or one of its trust marks failed, or a resolve response was rejected.
   */
  public static final AuditType ERROR = AuditType.of("federation_error");

  /** The name of the root field of a {@link #PEER_EVENT} that holds the name of the federation event. */
  public static final String PEER_EVENT_FIELD = "peer_event";

  /**
   * Hidden constructor.
   */
  private FederationAuditTypes() {
  }

}
