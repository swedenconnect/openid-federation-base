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
package se.swedenconnect.oidf.base.spring.client;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.sun.net.httpserver.HttpServer;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.observation.DefaultMeterObservationHandler;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.micrometer.observation.ObservationRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.http.client.observation.DefaultClientRequestObservationConvention;
import org.springframework.web.client.RestClient;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.metrics.EntityTagPolicy;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link FederationClientRequestObservationConvention}, with {@link RestClientFederationClient} built
 * from a {@link RestClient.Builder} that records observations, against a local HTTP server.
 *
 * @author Martin Lindström
 */
class FederationClientRequestObservationConventionTest {

  private static final String METER = "http.client.requests";

  private static final EntityID RESOLVER = new EntityID("https://resolver.example.com");

  private static final EntityID OP = new EntityID("https://op.example.com");

  private HttpServer server;

  private SimpleMeterRegistry meters;

  private ObservationRegistry observations;

  static Stream<Arguments> libraries() {
    return Stream.of(
        Arguments.of("jdk", ClientHttpRequestFactoryBuilder.jdk()),
        Arguments.of("apache", ClientHttpRequestFactoryBuilder.httpComponents()));
  }

  @BeforeEach
  void setUp() throws IOException {
    this.server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    this.server.createContext("/", exchange -> {
      exchange.getRequestBody().readAllBytes();
      final byte[] body = "a.b.c".getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body);
      exchange.close();
    });
    this.server.start();
    this.meters = new SimpleMeterRegistry();
    this.observations = ObservationRegistry.create();
    this.observations.observationConfig().observationHandler(DefaultMeterObservationHandler.builder(this.meters).build());
  }

  @AfterEach
  void tearDown() {
    this.server.stop(0);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void federationServicesAreNamedByEntity(final String name, final ClientHttpRequestFactoryBuilder<?> library)
      throws Exception {
    final RestClientFederationClient client = RestClientFederationClient.builder()
        .requestFactoryBuilder(library)
        .restClientBuilder(RestClient.builder().observationRegistry(this.observations))
        .build();

    client.get(this.uri("/resolve"), FederationEndpoint.RESOLVE, RESOLVER);
    client.postForm(this.uri("/status"), "trust_mark=a.b.c", Map.of(),
        FederationEndpoint.TRUST_MARK_STATUS, RESOLVER);
    client.get(this.uri("/ec"), FederationEndpoint.ENTITY_CONFIGURATION, OP);
    client.get(this.uri("/jwks"), FederationEndpoint.JWKS_URI, null);
    client.get(this.uri("/resolve"), FederationEndpoint.RESOLVE, null);

    assertThat(this.count(RESOLVER.getValue())).isEqualTo(2);
    assertThat(this.count(FederationClientRequestObservationConvention.CLIENT_NAME)).isEqualTo(3);
    assertThat(this.meters.get(METER).timers())
        .noneMatch(timer -> "127.0.0.1".equals(timer.getId().getTag("client.name")));
  }

  @Test
  void policyOfTheBuilderIsUsed() throws Exception {
    final RestClientFederationClient client = RestClientFederationClient.builder()
        .restClientBuilder(RestClient.builder().observationRegistry(this.observations))
        .entityTagPolicy(new EntityTagPolicy(EntityTagPolicy.Mode.NONE, List.of(OP)))
        .build();

    client.get(this.uri("/resolve"), FederationEndpoint.RESOLVE, RESOLVER);
    client.get(this.uri("/ec"), FederationEndpoint.ENTITY_CONFIGURATION, OP);

    assertThat(this.count(OP.getValue())).isEqualTo(1);
    assertThat(this.count(FederationClientRequestObservationConvention.CLIENT_NAME)).isEqualTo(1);
  }

  @Test
  void conventionOfTheBuilderReplacesTheFederationConvention() throws Exception {
    final RestClientFederationClient client = RestClientFederationClient.builder()
        .restClientBuilder(RestClient.builder().observationRegistry(this.observations))
        .observationConvention(new DefaultClientRequestObservationConvention())
        .build();

    client.get(this.uri("/resolve"), FederationEndpoint.RESOLVE, RESOLVER);

    assertThat(this.count("127.0.0.1")).isEqualTo(1);
  }

  @Test
  void requestWithoutAttributesGetsTheFixedName() {
    final RestClient restClient = RestClient.builder()
        .observationRegistry(this.observations)
        .observationConvention(new FederationClientRequestObservationConvention(null))
        .build();

    restClient.get().uri(this.uri("/ec")).retrieve().toBodilessEntity();

    assertThat(this.count(FederationClientRequestObservationConvention.CLIENT_NAME)).isEqualTo(1);
  }

  @Test
  void givenBuilderIsNotChanged() {
    final RestClient.Builder given = RestClient.builder().observationRegistry(this.observations);
    RestClientFederationClient.builder().restClientBuilder(given).build();

    given.build().get().uri(this.uri("/ec")).retrieve().toBodilessEntity();

    assertThat(this.count("127.0.0.1")).isEqualTo(1);
  }

  private long count(final String clientName) {
    return this.meters.get(METER).tag("client.name", clientName).timers().stream()
        .mapToLong(Timer::count)
        .sum();
  }

  private URI uri(final String path) {
    return URI.create("http://127.0.0.1:%d%s".formatted(this.server.getAddress().getPort(), path));
  }

}
