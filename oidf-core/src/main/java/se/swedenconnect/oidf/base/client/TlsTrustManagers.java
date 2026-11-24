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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;

/**
 * Trust managers and SSL contexts for the TLS settings of the federation client builders.
 *
 * @author Martin Lindström
 */
final class TlsTrustManagers {

  // Hidden
  private TlsTrustManagers() {
  }

  /**
   * Gives the trust manager for a trust store.
   *
   * @param trustStore the trust store, or {@code null} for the trusted certificates of the JDK
   * @return the trust manager
   * @throws IllegalStateException if the trust manager cannot be created
   */
  static @NonNull X509TrustManager forTrustStore(final @Nullable KeyStore trustStore) {
    try {
      final TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      factory.init(trustStore);
      return Arrays.stream(factory.getTrustManagers())
          .filter(X509TrustManager.class::isInstance)
          .map(X509TrustManager.class::cast)
          .findFirst()
          .orElseThrow(() -> new IllegalStateException("No X.509 trust manager"));
    }
    catch (final GeneralSecurityException e) {
      throw new IllegalStateException("Cannot create trust manager: " + e.getMessage(), e);
    }
  }

  /**
   * Gives a trust manager that checks the certificate chain with the given trust manager, but not the host name. In
   * the JDK, the host name is checked by an {@link X509ExtendedTrustManager} when it is given the connection.
   *
   * @param trustManager the trust manager that checks the chain
   * @return the trust manager
   */
  static @NonNull X509ExtendedTrustManager withoutHostnameCheck(final @NonNull X509TrustManager trustManager) {
    return new NoHostnameTrustManager(trustManager);
  }

  /**
   * Gives a trust manager that trusts any server.
   *
   * @return the trust manager
   */
  static @NonNull X509ExtendedTrustManager trustAll() {
    return new TrustAllTrustManager();
  }

  /**
   * Creates an SSL context with a trust manager.
   *
   * @param trustManager the trust manager
   * @return the SSL context
   * @throws IllegalStateException if the context cannot be created
   */
  static @NonNull SSLContext sslContext(final @NonNull TrustManager trustManager) {
    try {
      final SSLContext context = SSLContext.getInstance("TLS");
      context.init(null, new TrustManager[] { trustManager }, null);
      return context;
    }
    catch (final GeneralSecurityException e) {
      throw new IllegalStateException("Cannot create SSLContext: " + e.getMessage(), e);
    }
  }

  /**
   * Checks the certificate chain of a TLS server, but not its host name.
   */
  private static final class NoHostnameTrustManager extends X509ExtendedTrustManager {

    /** The trust manager that checks the chain. */
    private final X509TrustManager trustManager;

    /**
     * Constructor.
     *
     * @param trustManager the trust manager that checks the chain
     */
    NoHostnameTrustManager(final @NonNull X509TrustManager trustManager) {
      this.trustManager = trustManager;
    }

    /** {@inheritDoc} */
    @Override
    public void checkServerTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType,
        final @Nullable Socket socket) throws CertificateException {
      this.trustManager.checkServerTrusted(chain, authType);
    }

    /** {@inheritDoc} */
    @Override
    public void checkServerTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType,
        final @Nullable SSLEngine engine) throws CertificateException {
      this.trustManager.checkServerTrusted(chain, authType);
    }

    /** {@inheritDoc} */
    @Override
    public void checkServerTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType)
        throws CertificateException {
      this.trustManager.checkServerTrusted(chain, authType);
    }

    /** {@inheritDoc} */
    @Override
    public void checkClientTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType,
        final @Nullable Socket socket) throws CertificateException {
      this.trustManager.checkClientTrusted(chain, authType);
    }

    /** {@inheritDoc} */
    @Override
    public void checkClientTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType,
        final @Nullable SSLEngine engine) throws CertificateException {
      this.trustManager.checkClientTrusted(chain, authType);
    }

    /** {@inheritDoc} */
    @Override
    public void checkClientTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType)
        throws CertificateException {
      this.trustManager.checkClientTrusted(chain, authType);
    }

    /** {@inheritDoc} */
    @Override
    public X509Certificate @NonNull [] getAcceptedIssuers() {
      return this.trustManager.getAcceptedIssuers();
    }
  }

  /**
   * Trusts any TLS server.
   */
  private static final class TrustAllTrustManager extends X509ExtendedTrustManager {

    /** {@inheritDoc} */
    @Override
    public void checkServerTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType,
        final @Nullable Socket socket) {
    }

    /** {@inheritDoc} */
    @Override
    public void checkServerTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType,
        final @Nullable SSLEngine engine) {
    }

    /** {@inheritDoc} */
    @Override
    public void checkServerTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType) {
    }

    /** {@inheritDoc} */
    @Override
    public void checkClientTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType,
        final @Nullable Socket socket) {
    }

    /** {@inheritDoc} */
    @Override
    public void checkClientTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType,
        final @Nullable SSLEngine engine) {
    }

    /** {@inheritDoc} */
    @Override
    public void checkClientTrusted(final X509Certificate @NonNull [] chain, final @NonNull String authType) {
    }

    /** {@inheritDoc} */
    @Override
    public X509Certificate @NonNull [] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }

}
