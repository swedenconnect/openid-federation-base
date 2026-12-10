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

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.TrustManagerFactory;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for the TLS settings of {@link HttpClientFederationClient.Builder} and
 * {@link ApacheHttpClientFederationClient.Builder}, against a local HTTPS server whose certificate is issued to
 * {@code localhost}.
 *
 * @author Martin Lindström
 */
class HttpClientFederationClientTlsTest {

  private static final char[] PASSWORD = "secret".toCharArray();

  private static HttpsServer server;

  private static KeyStore trustStore;

  @BeforeAll
  static void startServer() throws Exception {
    final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    final KeyPair keyPair = generator.generateKeyPair();
    final X500Name name = new X500Name("CN=localhost");
    final Instant now = Instant.now();
    final X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(
        new JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date.from(now.minusSeconds(60)),
            Date.from(now.plus(Duration.ofDays(1))), name, keyPair.getPublic())
            .addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, "localhost")))
            .build(new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate())));

    final KeyStore keyStore = KeyStore.getInstance("PKCS12");
    keyStore.load(null, null);
    keyStore.setKeyEntry("server", keyPair.getPrivate(), PASSWORD, new Certificate[] { certificate });
    final KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    keyManagers.init(keyStore, PASSWORD);
    final SSLContext context = SSLContext.getInstance("TLS");
    context.init(keyManagers.getKeyManagers(), null, null);

    trustStore = KeyStore.getInstance("PKCS12");
    trustStore.load(null, null);
    trustStore.setCertificateEntry("server", certificate);

    server = HttpsServer.create(new InetSocketAddress(0), 0);
    server.setHttpsConfigurator(new HttpsConfigurator(context));
    server.createContext("/ec", exchange -> {
      final byte[] body = "a.b.c".getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body);
      exchange.close();
    });
    server.createContext("/downgrade", exchange -> {
      exchange.getResponseHeaders().add("Location", "http://127.0.0.1:1/ec");
      exchange.sendResponseHeaders(302, -1);
      exchange.close();
    });
    server.start();
  }

  @AfterAll
  static void stopServer() {
    server.stop(0);
  }

  @Test
  void untrustedServerIsRejected() {
    final HttpClientFederationClient client = HttpClientFederationClient.builder().build();
    assertThatThrownBy(() -> client.get(uri("localhost"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLHandshakeException.class);
  }

  @Test
  void trustStore() throws Exception {
    final HttpClientFederationClient client = HttpClientFederationClient.builder().trustStore(trustStore).build();
    assertThat(client.get(uri("localhost"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
    assertThatThrownBy(() -> client.get(uri("127.0.0.1"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLHandshakeException.class);
  }

  @Test
  void noHostnameVerification() throws Exception {
    final HttpClientFederationClient client = HttpClientFederationClient.builder()
        .trustStore(trustStore)
        .hostnameVerification(false)
        .build();
    assertThat(client.get(uri("127.0.0.1"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");

    final HttpClientFederationClient untrusted = HttpClientFederationClient.builder()
        .hostnameVerification(false)
        .build();
    assertThatThrownBy(() -> untrusted.get(uri("127.0.0.1"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLHandshakeException.class);
  }

  @Test
  void trustAll() throws Exception {
    final HttpClientFederationClient client = HttpClientFederationClient.builder().trustAll().build();
    assertThat(client.get(uri("127.0.0.1"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
  }

  @Test
  void sslContext() throws Exception {
    final SSLContext context = trustStoreContext();
    final HttpClientFederationClient client = HttpClientFederationClient.builder().sslContext(context).build();
    assertThat(client.get(uri("localhost"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
  }

  @Test
  void redirectFromHttpsToHttpIsNotFollowed() throws Exception {
    assertThat(HttpClientFederationClient.builder().trustStore(trustStore).build().get(uri("localhost", "/downgrade"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)
        .status()).isEqualTo(302);
    try (final ApacheHttpClientFederationClient client =
        ApacheHttpClientFederationClient.builder().trustStore(trustStore).build()) {
      assertThat(client.get(uri("localhost", "/downgrade"),
          FederationEndpoint.ENTITY_CONFIGURATION, null).status()).isEqualTo(302);
    }
  }

  @Test
  void apache() throws Exception {
    try (final ApacheHttpClientFederationClient client = ApacheHttpClientFederationClient.builder().build()) {
      assertThatThrownBy(() -> client.get(uri("localhost"),
          FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLHandshakeException.class);
    }
    try (final ApacheHttpClientFederationClient client =
        ApacheHttpClientFederationClient.builder().trustStore(trustStore).build()) {
      assertThat(client.get(uri("localhost"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
      assertThatThrownBy(() -> client.get(uri("127.0.0.1"),
          FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLException.class);
    }
    try (final ApacheHttpClientFederationClient client = ApacheHttpClientFederationClient.builder()
        .trustStore(trustStore).hostnameVerification(false).build()) {
      assertThat(client.get(uri("127.0.0.1"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
    }
    try (final ApacheHttpClientFederationClient client =
        ApacheHttpClientFederationClient.builder().hostnameVerification(false).build()) {
      assertThatThrownBy(() -> client.get(uri("127.0.0.1"),
          FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLHandshakeException.class);
    }
    try (final ApacheHttpClientFederationClient client =
        ApacheHttpClientFederationClient.builder().trustAll().build()) {
      assertThat(client.get(uri("127.0.0.1"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
    }
    final SSLContext context = trustStoreContext();
    try (final ApacheHttpClientFederationClient client = ApacheHttpClientFederationClient.builder()
        .sslContext(context).hostnameVerification(false).build()) {
      assertThat(client.get(uri("127.0.0.1"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
    }
  }

  @Test
  void apacheSettingsThatCannotBeCombined() throws Exception {
    final ApacheHttpClientFederationClient.Builder trustAll =
        ApacheHttpClientFederationClient.builder().trustAll().trustStore(trustStore);
    assertThatThrownBy(trustAll::build).isInstanceOf(IllegalStateException.class);
    final ApacheHttpClientFederationClient.Builder sslContext =
        ApacheHttpClientFederationClient.builder().sslContext(SSLContext.getDefault()).trustStore(trustStore);
    assertThatThrownBy(sslContext::build).isInstanceOf(IllegalStateException.class);
  }

  @Test
  void settingsThatCannotBeCombined() throws Exception {
    final SSLContext context = SSLContext.getDefault();
    assertThatThrownBy(() -> HttpClientFederationClient.builder().trustAll().trustStore(trustStore).build())
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> HttpClientFederationClient.builder().sslContext(context).trustStore(trustStore).build())
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> HttpClientFederationClient.builder().sslContext(context).trustAll().build())
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> HttpClientFederationClient.builder().sslContext(context).hostnameVerification(false)
        .build()).isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> HttpClientFederationClient.builder().httpClient(HttpClient.newHttpClient())
        .connectTimeout(Duration.ofSeconds(1)).build()).isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> HttpClientFederationClient.builder().httpClient(HttpClient.newHttpClient())
        .trustAll().build()).isInstanceOf(IllegalStateException.class);
  }

  private static SSLContext trustStoreContext() throws Exception {
    final TrustManagerFactory trustManagers =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    trustManagers.init(trustStore);
    final SSLContext context = SSLContext.getInstance("TLS");
    context.init(null, trustManagers.getTrustManagers(), null);
    return context;
  }

  private static URI uri(final String host) {
    return uri(host, "/ec");
  }

  private static URI uri(final String host, final String path) {
    return URI.create("https://%s:%d%s".formatted(host, server.getAddress().getPort(), path));
  }

}
