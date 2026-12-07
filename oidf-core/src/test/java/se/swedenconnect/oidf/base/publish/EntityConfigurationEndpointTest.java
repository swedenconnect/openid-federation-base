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
package se.swedenconnect.oidf.base.publish;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.builder.EntityConfigurationBuilder;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.builder.TrustMarkBuilder;
import se.swedenconnect.oidf.base.cache.MutableClock;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.publish.EntityConfigurationProviderTest.NOW;
import static se.swedenconnect.oidf.base.publish.EntityConfigurationProviderTest.RP;
import static se.swedenconnect.oidf.base.publish.EntityConfigurationProviderTest.TMI;
import static se.swedenconnect.oidf.base.publish.EntityConfigurationProviderTest.TYPE;

/**
 * Test cases for {@link EntityConfigurationEndpoint}.
 *
 * @author Martin Lindström
 */
class EntityConfigurationEndpointTest {

  private static final EntityID OP = new EntityID("https://example.com/op/");

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final EntityConfigurationProvider rp = this.provider(RP, ec("rp-1"));

  private final EntityConfigurationProvider op = this.provider(OP, ec("op-1"));

  @Test
  void defaultPaths() {
    assertThat(EntityConfigurationEndpoint.defaultPath(RP)).isEqualTo("/.well-known/openid-federation");
    assertThat(EntityConfigurationEndpoint.defaultPath(new EntityID("https://rp.example.com/")))
        .isEqualTo("/.well-known/openid-federation");
    assertThat(EntityConfigurationEndpoint.defaultPath(OP)).isEqualTo("/op/.well-known/openid-federation");
    assertThat(EntityConfigurationEndpoint.defaultPath(new EntityID("https://example.com/a%20b")))
        .isEqualTo("/a%20b/.well-known/openid-federation");
  }

  @Test
  void servesEntityConfigurations() throws Exception {
    final EntityConfigurationEndpoint endpoint =
        new EntityConfigurationEndpoint(List.of(this.rp, this.op), null, null, null, this.clockSettings);

    final EntityConfigurationResponse response = endpoint.handle("GET", "/.well-known/openid-federation");
    assertThat(response).isNotNull();
    assertThat(response.status()).isEqualTo(200);
    assertThat(response.contentType()).isEqualTo("application/entity-statement+jwt");
    assertThat(response.headers()).containsExactly(Map.entry("Cache-Control", "max-age=604800"));
    assertThat(EntityConfigurationJwt.parse(Objects.requireNonNull(response.body())).getSubject()).isEqualTo(RP);

    final EntityConfigurationResponse opResponse = endpoint.handle("GET", "/op/.well-known/openid-federation");
    assertThat(opResponse).isNotNull();
    assertThat(EntityConfigurationJwt.parse(Objects.requireNonNull(opResponse.body())).getSubject()).isEqualTo(OP);

    this.clock.advance(Duration.ofHours(1));
    assertThat(Objects.requireNonNull(endpoint.handle("GET", "/.well-known/openid-federation")).headers())
        .containsEntry("Cache-Control", "max-age=601200");

    assertThat(endpoint.handle("GET", "/other/.well-known/openid-federation")).isNull();
    assertThat(endpoint.handle("GET", "/op/.well-known/openid-federation/")).isNull();
    assertThat(endpoint.handle("GET", "/")).isNull();
  }

  @Test
  void headAndOtherMethods() {
    final EntityConfigurationEndpoint endpoint = new EntityConfigurationEndpoint(List.of(this.rp));
    final EntityConfigurationResponse head = endpoint.handle("HEAD", "/.well-known/openid-federation");
    assertThat(head).isNotNull();
    assertThat(head.status()).isEqualTo(200);
    assertThat(head.contentType()).isEqualTo("application/entity-statement+jwt");
    assertThat(head.body()).isNull();

    final EntityConfigurationResponse post = endpoint.handle("POST", "/.well-known/openid-federation");
    assertThat(post).isNotNull();
    assertThat(post.status()).isEqualTo(405);
    assertThat(post.headers()).containsEntry("Allow", "GET, HEAD");
    assertThat(post.body()).isNull();
  }

  @Test
  void configuredPathAndNoStore() {
    final EntityConfigurationEndpoint endpoint = new EntityConfigurationEndpoint(List.of(this.rp, this.op),
        Map.of(OP, "/proxied/op/.well-known/openid-federation"),
        EntityConfigurationEndpoint.CacheControlConfiguration.noStore(), null, this.clockSettings);
    assertThat(endpoint.handle("GET", "/op/.well-known/openid-federation")).isNull();
    final EntityConfigurationResponse response = endpoint.handle("GET", "/proxied/op/.well-known/openid-federation");
    assertThat(response).isNotNull();
    assertThat(response.status()).isEqualTo(200);
    assertThat(response.headers()).containsEntry("Cache-Control", "no-store");
  }

  @Test
  void fixedMaxAge() {
    final EntityConfigurationEndpoint endpoint = new EntityConfigurationEndpoint(List.of(this.rp), null,
        EntityConfigurationEndpoint.CacheControlConfiguration.maxAge(Duration.ofHours(1)), null, this.clockSettings);
    assertThat(Objects.requireNonNull(endpoint.handle("GET", "/.well-known/openid-federation")).headers())
        .containsEntry("Cache-Control", "max-age=3600");

    final EntityConfigurationEndpoint longer = new EntityConfigurationEndpoint(List.of(this.rp), null,
        EntityConfigurationEndpoint.CacheControlConfiguration.maxAge(Duration.ofDays(30)), null,
        this.clockSettings);
    assertThat(Objects.requireNonNull(longer.handle("GET", "/.well-known/openid-federation")).headers())
        .containsEntry("Cache-Control", "max-age=604800");

    assertThatThrownBy(() -> EntityConfigurationEndpoint.CacheControlConfiguration.maxAge(Duration.ofSeconds(-1)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void maxAgeIsLimitedByTrustMarks() throws Exception {
    final CredentialFederationEntityKeys tmiKeys = this.keys(ec("tmi-1"));
    final FederationClient client = Mockito.mock(FederationClient.class);
    when(client.entityConfiguration(TMI)).thenAnswer(i -> new FederationStatementSigner(tmiKeys).sign(
        new EntityConfigurationBuilder(TMI).clockSettings(this.clockSettings).jwks(tmiKeys.getJwkSet()).build()));
    when(client.trustMark(any(EntityConfigurationJwt.class), eq(TYPE), eq(RP))).thenAnswer(
        i -> new FederationStatementSigner(tmiKeys).sign(new TrustMarkBuilder(TMI, RP, TYPE)
            .clockSettings(this.clockSettings).lifetime(Duration.ofHours(2)).build()));
    final EntityConfigurationProvider provider = EntityConfigurationProvider.builder(
            EntityConfigurationProviderTest.template(), this.keys(ec("rp-1")))
        .trustMark(new EntityConfigurationTrustMark(TMI, TYPE, null, null))
        .federationClient(client)
        .clockSettings(this.clockSettings)
        .build();
    final EntityConfigurationEndpoint endpoint =
        new EntityConfigurationEndpoint(List.of(provider), null, null, null, this.clockSettings);
    assertThat(Objects.requireNonNull(endpoint.handle("GET", "/.well-known/openid-federation")).headers())
        .containsEntry("Cache-Control", "max-age=7200");
  }

  @Test
  void cacheControlPerEntity() {
    final EntityConfigurationEndpoint endpoint = new EntityConfigurationEndpoint(List.of(this.rp, this.op), null,
        EntityConfigurationEndpoint.CacheControlConfiguration.noStore(),
        Map.of(OP, EntityConfigurationEndpoint.CacheControlConfiguration.maxAge(Duration.ofHours(1))),
        this.clockSettings);
    assertThat(Objects.requireNonNull(endpoint.handle("GET", "/.well-known/openid-federation")).headers())
        .containsEntry("Cache-Control", "no-store");
    assertThat(Objects.requireNonNull(endpoint.handle("GET", "/op/.well-known/openid-federation")).headers())
        .containsEntry("Cache-Control", "max-age=3600");
    assertThatThrownBy(() -> new EntityConfigurationEndpoint(List.of(this.rp), null, null,
        Map.of(OP, EntityConfigurationEndpoint.CacheControlConfiguration.noStore()), null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("no provider");
  }

  @Test
  void serverErrorWithoutValidEntityConfiguration() {
    final EntityConfigurationProvider broken =
        this.provider(RP, ec("old", NOW.minus(Duration.ofDays(2)), NOW.minus(Duration.ofDays(1))));
    final EntityConfigurationEndpoint endpoint = new EntityConfigurationEndpoint(List.of(broken));
    final EntityConfigurationResponse response = endpoint.handle("GET", "/.well-known/openid-federation");
    assertThat(response).isNotNull();
    assertThat(response.status()).isEqualTo(500);
    assertThat(response.contentType()).isEqualTo("application/json");
    assertThat(response.headers()).containsEntry("Cache-Control", "no-store");
    assertThat(response.body()).contains("\"error\":\"server_error\"");
  }

  @Test
  void invalidSettings() {
    assertThatThrownBy(() -> new EntityConfigurationEndpoint(List.of()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationEndpoint(List.of(this.rp, this.provider(RP, ec("rp-2")))))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("same path");
    assertThatThrownBy(() -> new EntityConfigurationEndpoint(List.of(this.rp, this.op),
        Map.of(OP, "/.well-known/openid-federation"), null, null, null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("same path");
    assertThatThrownBy(() -> new EntityConfigurationEndpoint(List.of(this.rp), Map.of(OP, "/op"), null, null, null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("no provider");
    assertThatThrownBy(() -> new EntityConfigurationEndpoint(List.of(this.rp), Map.of(RP, "rp"), null, null, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityConfigurationEndpoint(List.of(this.rp), Map.of(RP, "/rp?x=1"), null, null,
        null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private EntityConfigurationProvider provider(final EntityID entityId, final PkiCredential credential) {
    return EntityConfigurationProvider.builder(
            new EntityConfigurationTemplate(entityId, null, null, null, null, null, null, null),
            this.keys(credential))
        .clockSettings(this.clockSettings)
        .build();
  }

  private CredentialFederationEntityKeys keys(final PkiCredential... credentials) {
    return new CredentialFederationEntityKeys(new PkiCredentialCollection(List.of(credentials), this.clock));
  }

}
