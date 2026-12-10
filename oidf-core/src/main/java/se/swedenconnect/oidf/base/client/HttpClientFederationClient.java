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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.client.auth.ClientAuthenticationCallback;
import se.swedenconnect.oidf.base.event.FederationListeners;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;

/**
 * A {@link FederationClient} on the {@link HttpClient} of {@code java.net.http}.
 * <p>
 * The client is created with {@link #builder()}, or with the default settings, without caching, by the
 * constructor. Redirects are followed except from {@code https} to {@code http}, and a proxy is used as the JVM's
 * proxy settings say ({@code https.proxyHost} and the related system properties). A supplied {@link HttpClient} is
 * used as it is configured; only the read timeout is set on each request.
 * </p>
 *
 * @author Martin Lindström
 */
public class HttpClientFederationClient extends AbstractFederationClient {

  /** The HTTP client. */
  private final HttpClient httpClient;

  /** The time within which a request must be answered. */
  private final Duration readTimeout;

  /**
   * Creates a client with the default settings.
   */
  public HttpClientFederationClient() {
    this(builder().createHttpClient(), AbstractFederationClientBuilder.DEFAULT_READ_TIMEOUT, CacheSettings.none(),
        null, null);
  }

  /**
   * Constructor used by the builder.
   *
   * @param httpClient the HTTP client
   * @param readTimeout the time within which a request must be answered
   * @param cacheSettings the cache settings
   * @param listeners the listeners, or {@code null}
   * @param clientAuthentication the client authentication callback, or {@code null}
   */
  private HttpClientFederationClient(final @NonNull HttpClient httpClient, final @NonNull Duration readTimeout,
      final @NonNull CacheSettings cacheSettings, final @Nullable FederationListeners listeners,
      final @Nullable ClientAuthenticationCallback clientAuthentication) {
    super(cacheSettings, listeners, clientAuthentication);
    this.httpClient = httpClient;
    this.readTimeout = readTimeout;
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
    return this.send(HttpRequest.newBuilder(uri).timeout(this.readTimeout).GET().build());
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
      final @NonNull Map<String, String> headers, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException {
    final HttpRequest.Builder request = HttpRequest.newBuilder(uri)
        .timeout(this.readTimeout)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(encodedForm, StandardCharsets.UTF_8));
    headers.forEach(request::header);
    return this.send(request.build());
  }

  /**
   * Sends a request.
   *
   * @param request the request
   * @return the response
   * @throws IOException if the request fails or the thread is interrupted
   */
  private @NonNull HttpResult send(final @NonNull HttpRequest request) throws IOException {
    try {
      final HttpResponse<String> response =
          this.httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
      return new HttpResult(response.statusCode(), response.headers().firstValue("Content-Type").orElse(null),
          response.body());
    }
    catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("Interrupted while waiting for " + request.uri());
    }
  }

  /**
   * Builder for {@link HttpClientFederationClient}.
   * <p>
   * Only the read timeout can be combined with a supplied {@link HttpClient}, and host name verification cannot be
   * turned off together with an {@link SSLContext}, since {@code java.net.http} leaves the host name check to the
   * trust manager. {@link #build()} fails if they are.
   * </p>
   */
  public static final class Builder extends AbstractFederationClientBuilder<HttpClientFederationClient, Builder> {

    /** A supplied HTTP client, or {@code null}. */
    private @Nullable HttpClient httpClient;

    /**
     * Use the builder method.
     */
    private Builder() {
    }

    /**
     * Uses the given {@link HttpClient} as it is configured. Only the read timeout can be combined with it.
     *
     * @param httpClient the HTTP client
     * @return the builder
     */
    public @NonNull Builder httpClient(final @NonNull HttpClient httpClient) {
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
    public @NonNull HttpClientFederationClient build() {
      if (this.httpClient != null) {
        if (this.isConnectionConfigured()) {
          throw new IllegalStateException("Only the read timeout can be combined with a supplied HttpClient");
        }
        return new HttpClientFederationClient(this.httpClient, this.getReadTimeout(), this.createCacheSettings(),
            this.getListeners(), this.getClientAuthentication());
      }
      return new HttpClientFederationClient(this.createHttpClient(), this.getReadTimeout(),
          this.createCacheSettings(), this.getListeners(), this.getClientAuthentication());
    }

    /**
     * Creates the HTTP client from the settings.
     *
     * @return the HTTP client
     * @throws IllegalStateException if settings that cannot be combined are set
     */
    private @NonNull HttpClient createHttpClient() {
      if (this.getSslContext() != null && !this.isHostnameVerification()) {
        throw new IllegalStateException("Host name verification cannot be turned off with an SSLContext");
      }
      final HttpClient.Builder builder = HttpClient.newBuilder()
          .connectTimeout(this.getConnectTimeout())
          .followRedirects(HttpClient.Redirect.NORMAL);
      final SSLContext context = this.createSslContext(true);
      if (context != null) {
        builder.sslContext(context);
      }
      return builder.build();
    }
  }

}
