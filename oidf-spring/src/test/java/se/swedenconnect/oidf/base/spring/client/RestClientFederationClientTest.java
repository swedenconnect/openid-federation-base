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

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.web.client.RestClient;
import se.swedenconnect.oidf.base.client.AbstractFederationClient;
import se.swedenconnect.oidf.base.client.CacheSettings;
import se.swedenconnect.oidf.base.client.FederationEndpoint;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * Test cases for {@link RestClientFederationClient}, against a local HTTP server, with the HTTP clients of the JDK and
 * Apache HttpClient. The endpoint methods, which require {@code https}, are tested with the federation client's own
 * tests in {@code oidf-core}.
 *
 * @author Martin Lindström
 */
class RestClientFederationClientTest {

  private final AtomicReference<String> requestBody = new AtomicReference<>();

  private final AtomicReference<String> requestContentType = new AtomicReference<>();

  private final AtomicReference<String> requestAuthorization = new AtomicReference<>();

  private HttpServer server;

  static Stream<Arguments> libraries() {
    return Stream.of(
        Arguments.of("jdk", ClientHttpRequestFactoryBuilder.jdk()),
        Arguments.of("apache", ClientHttpRequestFactoryBuilder.httpComponents()));
  }

  @BeforeEach
  void startServer() throws IOException {
    this.server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    this.server.createContext("/ec", exchange -> respond(exchange, 200, "application/entity-statement+jwt", "a.b.c"));
    this.server.createContext("/error", exchange -> respond(exchange, 404, "application/json", "{}"));
    this.server.createContext("/empty", exchange -> respond(exchange, 200, null, ""));
    this.server.createContext("/moved", exchange -> {
      exchange.getResponseHeaders().add("Location", "/ec");
      respond(exchange, 302, null, "");
    });
    this.server.createContext("/slow", exchange -> {
      try {
        Thread.sleep(1500);
      }
      catch (final InterruptedException e) {
        Thread.currentThread().interrupt();
      }
      respond(exchange, 200, null, "late");
    });
    this.server.createContext("/status", exchange -> {
      this.requestBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
      this.requestContentType.set(exchange.getRequestHeaders().getFirst("Content-Type"));
      this.requestAuthorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
      respond(exchange, 200, "application/trust-mark-status-response+jwt", exchange.getRequestMethod());
    });
    this.server.start();
  }

  @AfterEach
  void stopServer() {
    this.server.stop(0);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void get(final String name, final ClientHttpRequestFactoryBuilder<?> library) throws Exception {
    final RestClientFederationClient client = this.client(library);
    assertThat(client.get(this.uri("/ec"), FederationEndpoint.ENTITY_CONFIGURATION, null)).isEqualTo(
        new AbstractFederationClient.HttpResult(200, "application/entity-statement+jwt", "a.b.c"));
    assertThat(client.get(this.uri("/error"), FederationEndpoint.ENTITY_CONFIGURATION, null))
        .isEqualTo(new AbstractFederationClient.HttpResult(404, "application/json", "{}"));
    assertThat(client.get(this.uri("/empty"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void postForm(final String name, final ClientHttpRequestFactoryBuilder<?> library) throws Exception {
    final AbstractFederationClient.HttpResult result =
        this.client(library).postForm(this.uri("/status"), "trust_mark=a.b.c", Map.of(),
            FederationEndpoint.TRUST_MARK_STATUS, null);
    assertThat(result.body()).isEqualTo("POST");
    assertThat(this.requestBody.get()).isEqualTo("trust_mark=a.b.c");
    assertThat(this.requestContentType.get()).startsWith("application/x-www-form-urlencoded");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void postFormWithHeaders(final String name, final ClientHttpRequestFactoryBuilder<?> library) throws Exception {
    assertThat(this.client(library).postForm(this.uri("/status"), "a=b", Map.of("Authorization", "Basic x"),
        FederationEndpoint.TRUST_MARK_STATUS, null).body())
        .isEqualTo("POST");
    assertThat(this.requestBody.get()).isEqualTo("a=b");
    assertThat(this.requestAuthorization.get()).isEqualTo("Basic x");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void redirectIsFollowed(final String name, final ClientHttpRequestFactoryBuilder<?> library) throws Exception {
    assertThat(this.client(library).get(this.uri("/moved"),
        FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void readTimeout(final String name, final ClientHttpRequestFactoryBuilder<?> library) {
    final RestClientFederationClient client = this.client(library);
    final Throwable thrown = catchThrowable(() -> client.get(this.uri("/slow"),
        FederationEndpoint.ENTITY_CONFIGURATION, null));
    assertThat(thrown).isInstanceOf(IOException.class);
    assertThat(Stream.iterate(thrown, Objects::nonNull, Throwable::getCause))
        .anyMatch(e -> e instanceof HttpTimeoutException || e instanceof SocketTimeoutException);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void connectionRefused(final String name, final ClientHttpRequestFactoryBuilder<?> library) throws Exception {
    final int port;
    try (final ServerSocket socket = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
      port = socket.getLocalPort();
    }
    final RestClientFederationClient client = this.client(library);
    assertThatThrownBy(() -> client.get(URI.create("http://127.0.0.1:%d/ec".formatted(port)),
        FederationEndpoint.ENTITY_CONFIGURATION, null))
        .isInstanceOf(ConnectException.class);
  }

  @Test
  void timeoutsOfTheSettingsAreUsedWhenTheBuilderHasNone() throws Exception {
    final RestClientFederationClient fromSettings = RestClientFederationClient.builder()
        .requestFactoryBuilder(ClientHttpRequestFactoryBuilder.jdk())
        .httpClientSettings(HttpClientSettings.defaults().withReadTimeout(Duration.ofMillis(500)))
        .build();
    assertThatThrownBy(() -> fromSettings.get(this.uri("/slow"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(IOException.class);

    final RestClientFederationClient fromBuilder = RestClientFederationClient.builder()
        .requestFactoryBuilder(ClientHttpRequestFactoryBuilder.jdk())
        .httpClientSettings(HttpClientSettings.defaults().withReadTimeout(Duration.ofMillis(500)))
        .readTimeout(Duration.ofSeconds(5))
        .build();
    assertThat(fromBuilder.get(this.uri("/slow"),
        FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("late");
  }

  @Test
  void suppliedRestClient() throws Exception {
    final RestClientFederationClient client = new RestClientFederationClient(RestClient.create(), null);
    assertThat(client.get(this.uri("/ec"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
    assertThat(new RestClientFederationClient(RestClient.create(), CacheSettings.none())).isNotNull();
  }

  @Test
  void defaults() throws Exception {
    assertThat(RestClientFederationClient.builder().build().get(this.uri("/ec"),
        FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
  }

  private RestClientFederationClient client(final ClientHttpRequestFactoryBuilder<?> library) {
    return RestClientFederationClient.builder()
        .requestFactoryBuilder(library)
        .connectTimeout(Duration.ofSeconds(1))
        .readTimeout(Duration.ofMillis(500))
        .build();
  }

  private URI uri(final String path) {
    return URI.create("http://127.0.0.1:%d%s".formatted(this.server.getAddress().getPort(), path));
  }

  private static void respond(final HttpExchange exchange, final int status, final String contentType,
      final String body) throws IOException {
    if (contentType != null) {
      exchange.getResponseHeaders().add("Content-Type", contentType);
    }
    final byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
    if (bytes.length > 0) {
      exchange.getResponseBody().write(bytes);
    }
    exchange.close();
  }

}
