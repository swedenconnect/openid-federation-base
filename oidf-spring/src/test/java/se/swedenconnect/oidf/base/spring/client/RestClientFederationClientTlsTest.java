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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslStoreBundle;
import se.swedenconnect.oidf.base.client.FederationEndpoint;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManagerFactory;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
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
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for the TLS settings of {@link RestClientFederationClient.Builder}, against a local HTTPS server whose
 * certificate is issued to {@code localhost}.
 *
 * @author Martin Lindström
 */
class RestClientFederationClientTlsTest {

  private static final char[] PASSWORD = "secret".toCharArray();

  private static HttpsServer server;

  private static KeyStore trustStore;

  static Stream<Arguments> libraries() {
    return Stream.of(
        Arguments.of("jdk", ClientHttpRequestFactoryBuilder.jdk()),
        Arguments.of("apache", ClientHttpRequestFactoryBuilder.httpComponents()));
  }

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
    server.start();
  }

  @AfterAll
  static void stopServer() {
    server.stop(0);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void untrustedServerIsRejected(final String name, final ClientHttpRequestFactoryBuilder<?> library) {
    final RestClientFederationClient client = builder(library).build();
    assertThatThrownBy(() -> client.get(uri("localhost"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLException.class);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void trustStore(final String name, final ClientHttpRequestFactoryBuilder<?> library) throws Exception {
    final RestClientFederationClient client = builder(library).trustStore(trustStore).build();
    assertThat(client.get(uri("localhost"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
    assertThatThrownBy(() -> client.get(uri("127.0.0.1"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLException.class);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void sslBundle(final String name, final ClientHttpRequestFactoryBuilder<?> library) throws Exception {
    final RestClientFederationClient client = builder(library).sslBundle(bundle()).build();
    assertThat(client.get(uri("localhost"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");

    final RestClientFederationClient fromSettings =
        builder(library).httpClientSettings(HttpClientSettings.ofSslBundle(bundle())).build();
    assertThat(fromSettings.get(uri("localhost"),
        FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void sslContext(final String name, final ClientHttpRequestFactoryBuilder<?> library) throws Exception {
    final RestClientFederationClient client = builder(library).sslContext(trustStoreContext()).build();
    assertThat(client.get(uri("localhost"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void noHostnameVerification(final String name, final ClientHttpRequestFactoryBuilder<?> library)
      throws Exception {
    final RestClientFederationClient client =
        builder(library).trustStore(trustStore).hostnameVerification(false).build();
    assertThat(client.get(uri("127.0.0.1"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");

    final RestClientFederationClient untrusted = builder(library).hostnameVerification(false).build();
    assertThatThrownBy(() -> untrusted.get(uri("127.0.0.1"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLException.class);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void trustAll(final String name, final ClientHttpRequestFactoryBuilder<?> library) throws Exception {
    assertThat(builder(library).trustAll().build().get(uri("127.0.0.1"),
        FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
  }

  @Test
  void apacheWithoutHostnameVerificationAndSslBundle() throws Exception {
    final RestClientFederationClient client = builder(ClientHttpRequestFactoryBuilder.httpComponents())
        .sslBundle(bundle()).hostnameVerification(false).build();
    assertThat(client.get(uri("127.0.0.1"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
  }

  @Test
  void otherLibrariesStillCheckHostNames() throws Exception {
    final RestClientFederationClient client = builder(ClientHttpRequestFactoryBuilder.simple())
        .trustStore(trustStore).hostnameVerification(false).build();
    assertThat(client.get(uri("localhost"), FederationEndpoint.ENTITY_CONFIGURATION, null).body()).isEqualTo("a.b.c");
    assertThatThrownBy(() -> client.get(uri("127.0.0.1"),
        FederationEndpoint.ENTITY_CONFIGURATION, null)).isInstanceOf(SSLException.class);
  }

  @Test
  void settingsThatCannotBeCombined() throws Exception {
    final SslBundle bundle = bundle();
    final SSLContext context = trustStoreContext();
    assertThatThrownBy(() -> RestClientFederationClient.builder().sslBundle(bundle).trustStore(trustStore).build())
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> RestClientFederationClient.builder().sslBundle(bundle).sslContext(context).build())
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> RestClientFederationClient.builder().sslBundle(bundle).trustAll().build())
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> builder(ClientHttpRequestFactoryBuilder.jdk()).sslBundle(bundle)
        .hostnameVerification(false).build()).isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> builder(ClientHttpRequestFactoryBuilder.jdk()).sslContext(context)
        .hostnameVerification(false).build()).isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> builder(ClientHttpRequestFactoryBuilder.jdk())
        .httpClientSettings(HttpClientSettings.ofSslBundle(bundle)).hostnameVerification(false).build())
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> RestClientFederationClient.builder().trustAll().trustStore(trustStore).build())
        .isInstanceOf(IllegalStateException.class);
  }

  private static RestClientFederationClient.Builder builder(final ClientHttpRequestFactoryBuilder<?> library) {
    return RestClientFederationClient.builder().requestFactoryBuilder(library);
  }

  private static SslBundle bundle() {
    return SslBundle.of(SslStoreBundle.of(null, null, trustStore));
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
    return URI.create("https://%s:%d/ec".formatted(host, server.getAddress().getPort()));
  }

}
