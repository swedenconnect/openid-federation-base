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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.DefaultRedirectStrategy;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy;
import org.apache.hc.client5.http.ssl.HostnameVerificationPolicy;
import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.HttpRequest;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.http.protocol.HttpContext;
import org.apache.hc.core5.util.Timeout;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.client.auth.ClientAuthenticationCallback;
import se.swedenconnect.oidf.base.event.FederationListeners;

import javax.net.ssl.SSLContext;
import java.io.Closeable;
import java.io.IOException;
import java.net.ProxySelector;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Objects;

/**
 * A {@link FederationClient} on Apache HttpClient 5 (classic API). Apache HttpClient is an optional dependency of
 * {@code oidf-core}, and must be added by the application that uses this class.
 * <p>
 * The client is created with {@link #builder()}, or with the default settings, without caching, by the
 * constructor. Redirects are followed except from {@code https} to {@code http}, and a proxy is used as the JVM's
 * proxy settings say ({@code https.proxyHost} and the related system properties). A supplied
 * {@link CloseableHttpClient} is used as it is configured.
 * </p>
 * <p>
 * {@link #close()} closes the HTTP client that the builder created, but not a supplied one.
 * </p>
 *
 * @author Martin Lindström
 */
public class ApacheHttpClientFederationClient extends AbstractFederationClient implements Closeable {

  /** The content type of a form. */
  private static final ContentType FORM = ContentType.create("application/x-www-form-urlencoded");

  /** The HTTP client. */
  private final CloseableHttpClient httpClient;

  /** Whether the HTTP client was created by the builder, and is closed by {@link #close()}. */
  private final boolean ownsHttpClient;

  /**
   * Creates a client with the default settings.
   */
  public ApacheHttpClientFederationClient() {
    this(builder().createHttpClient(), true, CacheSettings.none(), null, null);
  }

  /**
   * Constructor used by the builder.
   *
   * @param httpClient the HTTP client
   * @param ownsHttpClient whether the HTTP client is closed by {@link #close()}
   * @param cacheSettings the cache settings
   * @param listeners the listeners, or {@code null}
   * @param clientAuthentication the client authentication callback, or {@code null}
   */
  private ApacheHttpClientFederationClient(final @NonNull CloseableHttpClient httpClient,
      final boolean ownsHttpClient, final @NonNull CacheSettings cacheSettings,
      final @Nullable FederationListeners listeners,
      final @Nullable ClientAuthenticationCallback clientAuthentication) {
    super(cacheSettings, listeners, clientAuthentication);
    this.httpClient = httpClient;
    this.ownsHttpClient = ownsHttpClient;
  }

  /**
   * Creates a builder.
   *
   * @return the builder
   */
  public static @NonNull Builder builder() {
    return new Builder();
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull HttpResult get(final @NonNull URI uri, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException {
    return this.send(new HttpGet(uri));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
      final @NonNull Map<String, String> headers, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException {
    final HttpPost post = new HttpPost(uri);
    post.setEntity(new StringEntity(encodedForm, FORM));
    headers.forEach(post::addHeader);
    return this.send(post);
  }

  /**
   * Closes the HTTP client if it was created by the builder.
   *
   * @throws IOException if the HTTP client cannot be closed
   */
  @Override
  public void close() throws IOException {
    if (this.ownsHttpClient) {
      this.httpClient.close();
    }
  }

  /**
   * Sends a request.
   *
   * @param request the request
   * @return the response
   * @throws IOException if the request fails
   */
  private @NonNull HttpResult send(final @NonNull ClassicHttpRequest request) throws IOException {
    return this.httpClient.execute(request, response -> {
      final Header contentType = response.getFirstHeader("Content-Type");
      return new HttpResult(response.getCode(), contentType != null ? contentType.getValue() : null,
          response.getEntity() != null ? EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8) : null);
    });
  }

  /**
   * Builder for {@link ApacheHttpClientFederationClient}.
   * <p>
   * No settings can be combined with a supplied {@link CloseableHttpClient}, since a request configuration on each
   * request would replace the client's own. {@link #build()} fails if they are.
   * </p>
   */
  public static final class Builder
      extends AbstractFederationClientBuilder<ApacheHttpClientFederationClient, Builder> {

    /** A supplied HTTP client, or {@code null}. */
    private @Nullable CloseableHttpClient httpClient;

    /**
     * Use the builder method.
     */
    private Builder() {
    }

    /**
     * Uses the given {@link CloseableHttpClient} as it is configured. It cannot be combined with the other settings,
     * and it is not closed by {@link ApacheHttpClientFederationClient#close()}.
     *
     * @param httpClient the HTTP client
     * @return the builder
     */
    public @NonNull Builder httpClient(final @NonNull CloseableHttpClient httpClient) {
      this.httpClient = Objects.requireNonNull(httpClient, "httpClient must not be null");
      return this;
    }

    /** {@inheritDoc} */
    @Override
    protected @NonNull Builder self() {
      return this;
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull ApacheHttpClientFederationClient build() {
      if (this.httpClient != null) {
        if (this.isConnectionConfigured() || this.isReadTimeoutSet()) {
          throw new IllegalStateException("No other settings can be combined with a supplied HttpClient");
        }
        return new ApacheHttpClientFederationClient(this.httpClient, false, this.createCacheSettings(),
            this.getListeners(), this.getClientAuthentication());
      }
      return new ApacheHttpClientFederationClient(this.createHttpClient(), true, this.createCacheSettings(),
          this.getListeners(), this.getClientAuthentication());
    }

    /**
     * Creates the HTTP client from the settings. The read timeout is used both as the time within which a response
     * must arrive and as the longest time between two packets of the response.
     *
     * @return the HTTP client
     * @throws IllegalStateException if settings that cannot be combined are set
     */
    private @NonNull CloseableHttpClient createHttpClient() {
      final Timeout readTimeout = Timeout.of(this.getReadTimeout());
      final PoolingHttpClientConnectionManagerBuilder connectionManager = PoolingHttpClientConnectionManagerBuilder
          .create()
          .setDefaultConnectionConfig(ConnectionConfig.custom()
              .setConnectTimeout(Timeout.of(this.getConnectTimeout()))
              .setSocketTimeout(readTimeout)
              .build());
      final boolean noHostnameCheck = this.isTrustAll() || !this.isHostnameVerification();
      final SSLContext created = this.createSslContext(false);
      final SSLContext context = created == null && noHostnameCheck
          ? TlsTrustManagers.sslContext(TlsTrustManagers.forTrustStore(null))
          : created;
      if (context != null) {
        connectionManager.setTlsSocketStrategy(noHostnameCheck
            ? new DefaultClientTlsStrategy(context, HostnameVerificationPolicy.CLIENT, NoopHostnameVerifier.INSTANCE)
            : new DefaultClientTlsStrategy(context));
      }
      final HttpClientBuilder builder = HttpClients.custom()
          .setConnectionManager(connectionManager.build())
          .setDefaultRequestConfig(RequestConfig.custom().setResponseTimeout(readTimeout).build())
          .setRedirectStrategy(new NoDowngradeRedirectStrategy())
          .setProxySelector(ProxySelector.getDefault());
      return builder.build();
    }
  }

  /**
   * Follows redirects, except from {@code https} to {@code http}.
   */
  private static final class NoDowngradeRedirectStrategy extends DefaultRedirectStrategy {

    /** {@inheritDoc} */
    @Override
    public boolean isRedirectAllowed(final @NonNull HttpHost currentTarget, final @NonNull HttpHost newTarget,
        final @NonNull HttpRequest redirect, final @Nullable HttpContext context) {
      if ("https".equalsIgnoreCase(currentTarget.getSchemeName())
          && !"https".equalsIgnoreCase(newTarget.getSchemeName())) {
        return false;
      }
      return super.isRedirectAllowed(currentTarget, newTarget, redirect, context);
    }
  }

}
