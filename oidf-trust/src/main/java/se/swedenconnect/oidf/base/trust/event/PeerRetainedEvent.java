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
package se.swedenconnect.oidf.base.trust.event;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;

import java.time.Instant;

/**
 * Published by the peer registry when the federation no longer knows a held peer, and it is kept until it
 * expires.
 *
 * @author Martin Lindström
 */
public class PeerRetainedEvent extends PeerEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_peer_retained";

  /**
   * Constructor.
   *
   * @param time when the change was made
   * @param entityType the Entity Type of the source
   * @param record the new record
   */
  public PeerRetainedEvent(final @NonNull Instant time, final @NonNull EntityType entityType,
      final @NonNull PeerRecord<?> record) {
    super(time, entityType, record);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

}
