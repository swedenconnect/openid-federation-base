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
package se.swedenconnect.oidf.base.metrics;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.client.FederationEndpoint;

import java.util.EnumSet;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link EntityTagPolicy}.
 *
 * @author Martin Lindström
 */
class EntityTagPolicyTest {

  private static final EntityID ENTITY = new EntityID("https://ta.example.com");

  private static final EntityID OP = new EntityID("https://op.example.com");

  private static final EnumSet<FederationEndpoint> FEDERATION_SERVICES = EnumSet.of(FederationEndpoint.FETCH,
      FederationEndpoint.SUBORDINATE_LISTING, FederationEndpoint.TRUST_MARK, FederationEndpoint.TRUST_MARKED_LISTING,
      FederationEndpoint.TRUST_MARK_STATUS, FederationEndpoint.RESOLVE, FederationEndpoint.HISTORICAL_KEYS);

  @Test
  void defaultsTagFederationServicesOnly() {
    final EntityTagPolicy policy = EntityTagPolicy.defaults();
    assertThat(policy.getMode()).isEqualTo(EntityTagPolicy.Mode.FEDERATION_SERVICES);
    assertThat(policy.getEntities()).isEmpty();
    for (final FederationEndpoint endpoint : FederationEndpoint.values()) {
      assertThat(policy.tagOf(endpoint, ENTITY))
          .as(endpoint.name())
          .isEqualTo(FEDERATION_SERVICES.contains(endpoint) ? ENTITY.getValue() : null);
    }
  }

  @Test
  void none() {
    final EntityTagPolicy policy = new EntityTagPolicy(EntityTagPolicy.Mode.NONE, null);
    for (final FederationEndpoint endpoint : FederationEndpoint.values()) {
      assertThat(policy.tagOf(endpoint, ENTITY)).isNull();
    }
  }

  @Test
  void all() {
    final EntityTagPolicy policy = new EntityTagPolicy(EntityTagPolicy.Mode.ALL, null);
    for (final FederationEndpoint endpoint : FederationEndpoint.values()) {
      assertThat(policy.tagOf(endpoint, ENTITY)).isEqualTo(ENTITY.getValue());
    }
  }

  @Test
  void listedEntitiesAreAlwaysTagged() {
    final EntityTagPolicy policy = new EntityTagPolicy(EntityTagPolicy.Mode.NONE, List.of(OP));
    assertThat(policy.tagOf(FederationEndpoint.ENTITY_CONFIGURATION, OP)).isEqualTo(OP.getValue());
    assertThat(policy.tagOf(FederationEndpoint.JWKS_URI, OP)).isEqualTo(OP.getValue());
    assertThat(policy.tagOf(FederationEndpoint.RESOLVE, ENTITY)).isNull();
  }

  @Test
  void unknownEntityIsNeverTagged() {
    final EntityTagPolicy policy = new EntityTagPolicy(EntityTagPolicy.Mode.ALL, List.of(OP));
    assertThat(policy.tagOf(FederationEndpoint.RESOLVE, null)).isNull();
    assertThat(policy.tagOf(FederationEndpoint.METADATA_URI, null)).isNull();
  }

}
