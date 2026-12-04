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
package se.swedenconnect.oidf.base;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.builder.EntityConfigurationBuilder;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.nimbus.federation.EntityConfigurationClaimsSet;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.keys.TestCredentials.keys;

/**
 * Test cases for {@link FederationStatementSigner}. Signing of each statement type is tested with its builder.
 *
 * @author Martin Lindström
 */
class FederationStatementSignerTest {

  private static final Instant NOW = Instant.parse("2026-11-25T12:00:00Z");

  private static final EntityID LEAF = new EntityID("https://rp.example.com");

  private final CredentialFederationEntityKeys keys = keys(NOW, ec("key-1"));

  @Test
  void invalidClaimsSet() {
    final EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(LEAF, Date.from(NOW),
        Date.from(NOW.plus(Duration.ofDays(1))), this.keys.getJwkSet());
    claimsSet.setClaim("authority_hints", "https://im.example.com");
    assertThatThrownBy(() -> new FederationStatementSigner(this.keys).sign(claimsSet))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void noSigningKey() {
    final CredentialFederationEntityKeys expired =
        keys(NOW, ec("old", NOW.minus(Duration.ofDays(2)), NOW.minus(Duration.ofDays(1))));
    final EntityConfigurationClaimsSet claimsSet = new EntityConfigurationBuilder(LEAF)
        .jwks(this.keys.getJwkSet()).build();
    assertThatThrownBy(() -> new FederationStatementSigner(expired).sign(claimsSet))
        .isInstanceOf(FederationSigningException.class);
  }

}
