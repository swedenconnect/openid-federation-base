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
package se.swedenconnect.oidf.base.client;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link ApacheHttpClientFederationClient}. The HTTP calls are tested against a local HTTP server; the
 * endpoint methods, which require {@code https}, are tested in {@link AbstractFederationClientTest}.
 *
 * @author Martin Lindström
 */
class ApacheHttpClientFederationClientTest {

  private final ApacheHttpClientFederationClient client = ApacheHttpClientFederationClient.builder()
      .connectTimeout(Duration.ofSeconds(1))
      .readTimeout(Duration.ofMillis(500))
      .build();

  private final AtomicReference<String> requestBody = new AtomicReference<>();

  private final AtomicReference<String> requestContentType = new AtomicReference<>();

  private final AtomicReference<String> requestAuthorization = new AtomicReference<>();

  private HttpServer server;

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
  void stop() throws IOException {
    this.client.close();
    this.server.stop(0);
  }

  @Test
  void get() throws Exception {
    assertThat(this.client.get(this.uri("/ec"), FederationEndpoint.ENTITY_CONFIGURATION, null)).isEqualTo(
        new AbstractFederationClient.HttpResult(200, "application/entity-statement+jwt", "a.b.c"));
    assertThat(this.client.get(this.uri("/error"), FederationEndpoint.ENTITY_CONFIGURATION, null))
        .isEqualTo(new AbstractFederationClient.HttpResult(404, "application/json", "{}"));
    assertThat(this.client.get(this.uri("/empty"),
        FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isNullOrEmpty();
  }

  @Test
  void postForm() throws Exception {
    final AbstractFederationClient.HttpResult result = this.client.postForm(this.uri("/status"), "trust_mark=a.b.c",
        Map.of(), FederationEndpoint.TRUST_MARK_STATUS, null);
    assertThat(result.body()).isEqualTo("POST");
    assertThat(this.requestBody.get()).isEqualTo("trust_mark=a.b.c");
    assertThat(this.requestContentType.get()).isEqualTo("application/x-www-form-urlencoded");
  }

  @Test
  void postFormWithHeaders() throws Exception {
    assertThat(this.client.postForm(this.uri("/status"), "a=b", Map.of("Authorization", "Basic x"),
        FederationEndpoint.TRUST_MARK_STATUS, null).body())
        .isEqualTo("POST");
    assertThat(this.requestBody.get()).isEqualTo("a=b");
    assertThat(this.requestAuthorization.get()).isEqualTo("Basic x");
  }

  @Test
  void redirectIsFollowed() throws Exception {
    assertThat(this.client.get(this.uri("/moved"),
        FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
  }

  @Test
  void suppliedClientKeepsItsConfigurationAndIsNotClosed() throws Exception {
    try (final CloseableHttpClient httpClient = HttpClients.custom().disableRedirectHandling().build()) {
      final ApacheHttpClientFederationClient supplied =
          ApacheHttpClientFederationClient.builder().httpClient(httpClient).build();
      assertThat(supplied.get(this.uri("/moved"),
          FederationEndpoint.ENTITY_CONFIGURATION, null).status()).isEqualTo(302);
      supplied.close();
      assertThat(supplied.get(this.uri("/ec"), FederationEndpoint.ENTITY_CONFIGURATION, null).status()).isEqualTo(200);
    }
    assertThatThrownBy(() -> ApacheHttpClientFederationClient.builder().httpClient(HttpClients.createDefault())
        .readTimeout(Duration.ofSeconds(1)).build()).isInstanceOf(IllegalStateException.class);
  }

  @Test
  void readTimeout() {
    assertThatThrownBy(() -> this.client.get(this.uri("/slow"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SocketTimeoutException.class);
  }

  @Test
  void connectionRefused() throws Exception {
    final int port;
    try (final ServerSocket socket = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
      port = socket.getLocalPort();
    }
    assertThatThrownBy(() -> this.client.get(URI.create("http://127.0.0.1:%d/ec".formatted(port)),
        FederationEndpoint.ENTITY_CONFIGURATION, null))
        .isInstanceOf(ConnectException.class);
  }

  @Test
  void timeoutsMustBePositive() throws Exception {
    assertThatThrownBy(() -> ApacheHttpClientFederationClient.builder().connectTimeout(Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> ApacheHttpClientFederationClient.builder().readTimeout(Duration.ofSeconds(-1)))
        .isInstanceOf(IllegalArgumentException.class);
    try (final ApacheHttpClientFederationClient defaults = new ApacheHttpClientFederationClient()) {
      assertThat(defaults.get(this.uri("/ec"), FederationEndpoint.ENTITY_CONFIGURATION, null).status()).isEqualTo(200);
    }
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
