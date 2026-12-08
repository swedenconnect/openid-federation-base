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
package se.swedenconnect.oidf.base.spring.autoconfigure.actuate;

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Gives the state of an entity's Entity Configuration as details, for the health indicator and the endpoint.
 *
 * @author Martin Lindström
 */
final class EntityConfigurationState {

  // Hidden
  private EntityConfigurationState() {
  }

  /**
   * Gives the state of an entity's Entity Configuration.
   *
   * @param entity the entity
   * @param status the status of its provider
   * @return the state
   */
  static @NonNull Map<String, Object> of(final @NonNull FederationEntity entity,
      final EntityConfigurationProvider.@NonNull Status status) {
    final Map<String, Object> state = new LinkedHashMap<>();
    state.put("entity-id", entity.getEntityId().getValue());
    final EntityConfigurationJwt current = status.entityConfiguration();
    if (current != null) {
      Details.putIfSet(state, "issued-at", Details.time(current.getIssueTime()));
      Details.putIfSet(state, "expires-at", Details.time(current.getExpirationTime()));
      state.put("signing-key-id", current.getKeyId());
    }
    else if (status.signingFailure() == null) {
      state.put("not-signed-yet", true);
    }
    state.put("key-ids", Details.keyIds(entity.getKeys().getJwkSet()));
    if (status.signingFailure() != null) {
      state.put("signing-failure", Details.failure(status.signingFailureTime(), status.signingFailure()));
    }
    final List<Map<String, Object>> trustMarks = new ArrayList<>();
    for (final EntityConfigurationProvider.TrustMarkState trustMark : status.trustMarks()) {
      final Map<String, Object> t = new LinkedHashMap<>();
      t.put("type", trustMark.trustMarkType());
      t.put("issuer", trustMark.issuer().getValue());
      if (trustMark.trustMark() != null) {
        Details.putIfSet(t, "expires-at", Details.time(trustMark.trustMark().getExpirationTime()));
      }
      else {
        t.put("missing", true);
      }
      Details.putIfSet(t, "last-fetched", Details.time(trustMark.lastFetched()));
      if (trustMark.lastFailure() != null) {
        t.put("last-failure", Details.failure(trustMark.lastFailureTime(), trustMark.lastFailure()));
      }
      trustMarks.add(t);
    }
    if (!trustMarks.isEmpty()) {
      state.put("trust-marks", trustMarks);
    }
    return state;
  }

}
