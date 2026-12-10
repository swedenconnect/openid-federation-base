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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.http.client.HttpComponentsClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpRedirects;
import org.springframework.boot.http.client.JdkClientHttpRequestFactoryBuilder;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundleKey;
import org.springframework.boot.ssl.SslManagerBundle;
import org.springframework.boot.ssl.SslOptions;
import org.springframework.boot.ssl.SslStoreBundle;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.observation.ClientRequestObservationConvention;
import org.springframework.util.ClassUtils;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import se.swedenconnect.oidf.base.client.AbstractFederationClient;
import se.swedenconnect.oidf.base.client.AbstractFederationClientBuilder;
import se.swedenconnect.oidf.base.client.CacheSettings;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.client.auth.ClientAuthenticationCallback;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.metrics.EntityTagPolicy;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;

/**
 * A {@link FederationClient} on Spring's {@link RestClient}.
 * <p>
 * The client is created with {@link #builder()}, which sets up the HTTP client the way Spring Boot does, with a
 * {@link ClientHttpRequestFactoryBuilder} and {@link HttpClientSettings}, or with a {@link RestClient} that the
 * application has configured itself. Responses with an error status are returned to the federation client as they
 * are, not as exceptions.
 * </p>
 * <p>
 * Each request carries the endpoint and the entity as the request attributes
 * {@link FederationClientRequestObservationConvention#ENDPOINT_ATTRIBUTE} and
 * {@link FederationClientRequestObservationConvention#ENTITY_ATTRIBUTE}, which the observation convention of the
 * builder reads.
 * </p>
 *
 * @author Martin Lindström
 */
public class RestClientFederationClient extends AbstractFederationClient {

  /** The REST client. */
  private final RestClient restClient;

  /**
   * Constructor.
   *
   * @param restClient the REST client, used as it is configured
   * @param cacheSettings the cache settings, or {@code null} for no cache
   */
  public RestClientFederationClient(final @NonNull RestClient restClient,
      final @Nullable CacheSettings cacheSettings) {
    this(restClient, cacheSettings, null);
  }

  /**
   * Constructor.
   *
   * @param restClient the REST client, used as it is configured
   * @param cacheSettings the cache settings, or {@code null} for no cache
   * @param listeners the listeners, of which the client calls the
   *     {@link se.swedenconnect.oidf.base.event.FederationClientListener}s, or {@code null} for none
   */
  public RestClientFederationClient(final @NonNull RestClient restClient,
      final @Nullable CacheSettings cacheSettings, final @Nullable FederationListeners listeners) {
    this(restClient, cacheSettings, listeners, null);
  }

  /**
   * Constructor.
   *
   * @param restClient the REST client, used as it is configured
   * @param cacheSettings the cache settings, or {@code null} for no cache
   * @param listeners the listeners, of which the client calls the
   *     {@link se.swedenconnect.oidf.base.event.FederationClientListener}s, or {@code null} for none
   * @param clientAuthentication the callback asked when an endpoint accepts or requires client authentication, or
   *     {@code null} for none
   */
  public RestClientFederationClient(final @NonNull RestClient restClient,
      final @Nullable CacheSettings cacheSettings, final @Nullable FederationListeners listeners,
      final @Nullable ClientAuthenticationCallback clientAuthentication) {
    super(cacheSettings != null ? cacheSettings : CacheSettings.none(), listeners, clientAuthentication);
    this.restClient = Objects.requireNonNull(restClient, "restClient must not be null");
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
    return exchange(this.restClient.get()
        .uri(uri)
        .attributes(a -> addAttributes(a, endpoint, entityId)));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
      final @NonNull Map<String, String> headers, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException {
    return exchange(this.restClient.post()
        .uri(uri)
        .attributes(a -> addAttributes(a, endpoint, entityId))
        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .headers(h -> headers.forEach(h::set))
        .body(encodedForm));
  }

  /**
   * Adds the endpoint and the entity to the attributes of a request, for the observation convention.
   *
   * @param attributes the request attributes
   * @param endpoint the endpoint that is called
   * @param entityId the entity that publishes the endpoint, or {@code null} if it is not known
   */
  private static void addAttributes(final @NonNull Map<String, Object> attributes,
      final @NonNull FederationEndpoint endpoint, final @Nullable EntityID entityId) {
    attributes.put(FederationClientRequestObservationConvention.ENDPOINT_ATTRIBUTE, endpoint);
    if (entityId != null) {
      attributes.put(FederationClientRequestObservationConvention.ENTITY_ATTRIBUTE, entityId);
    }
  }

  /**
   * Sends a request and reads the response, whatever its status.
   *
   * @param request the request
   * @return the response
   * @throws IOException if the request fails
   */
  private static @NonNull HttpResult exchange(final RestClient.@NonNull RequestHeadersSpec<?> request)
      throws IOException {
    try {
      return request.exchangeForRequiredValue((httpRequest, response) -> new HttpResult(
          response.getStatusCode().value(),
          response.getHeaders().getFirst(HttpHeaders.CONTENT_TYPE),
          new String(response.getBody().readAllBytes(), StandardCharsets.UTF_8)));
    }
    catch (final ResourceAccessException e) {
      if (e.getCause() instanceof final IOException cause) {
        throw cause;
      }
      throw new IOException(e.getMessage(), e);
    }
  }

  /**
   * Builder for {@link RestClientFederationClient}.
   * <p>
   * The HTTP client is created by a {@link ClientHttpRequestFactoryBuilder}, by default
   * {@link ClientHttpRequestFactoryBuilder#detect()}, from {@link HttpClientSettings}, by default
   * {@link HttpClientSettings#defaults()}. In a Spring Boot application, both are typically the application's own
   * beans, so that the federation client is set up like the application's other HTTP clients. The builder's settings
   * are put on top: the timeouts if they are set, the TLS settings, and redirects, which are always followed. The
   * timeouts of the settings are used when the builder has none, and the builder's defaults when neither has.
   * </p>
   * <p>
   * The TLS settings are given as an SSL bundle, or as a trust store, an {@link SSLContext} or trust all, which the
   * builder turns into an SSL bundle. Reactor Netty cannot use an {@code SSLContext}, so for Reactor Netty an
   * {@code SSLContext} and trust all are not applied, and the default trust is used. Turning off host name
   * verification, which trust all also does, is applied to the HTTP clients of the JDK and Apache HttpClient. Other
   * HTTP clients still check host names. A setting that is not applied is logged at WARN, and leaves the connection
   * checked more strictly than asked for. A proxy is set up through the JVM's proxy settings or the
   * {@link ClientHttpRequestFactoryBuilder}.
   * </p>
   * <p>
   * The {@link RestClient} is built from a {@link RestClient.Builder}, typically Spring Boot's, so that its
   * observations, tracing and customizers apply. The builder is cloned, and its request factory is replaced by the one
   * described above. The observation convention is a {@link FederationClientRequestObservationConvention}, which
   * keeps the number of time series of {@code http.client.requests} bounded, unless another is set with
   * {@link #observationConvention(ClientRequestObservationConvention)}.
   * </p>
   */
  public static final class Builder extends AbstractFederationClientBuilder<RestClientFederationClient, Builder> {

    /** The logger. */
    private static final Logger log = LoggerFactory.getLogger(Builder.class);

    /** Whether Apache HttpClient is on the class path. */
    private static final boolean APACHE_PRESENT = ClassUtils.isPresent(
        "org.apache.hc.client5.http.impl.classic.HttpClientBuilder", Builder.class.getClassLoader());

    /** The class name of the request factory builder for Reactor Netty. */
    private static final String REACTOR_BUILDER =
        "org.springframework.boot.http.client.ReactorClientHttpRequestFactoryBuilder";

    /** The class name of the request factory builder for Jetty. */
    private static final String JETTY_BUILDER =
        "org.springframework.boot.http.client.JettyClientHttpRequestFactoryBuilder";

    /** The SSL bundle, or {@code null}. */
    private @Nullable SslBundle sslBundle;

    /** The request factory builder, or {@code null} for {@link ClientHttpRequestFactoryBuilder#detect()}. */
    private @Nullable ClientHttpRequestFactoryBuilder<?> requestFactoryBuilder;

    /** The settings to start from, or {@code null} for {@link HttpClientSettings#defaults()}. */
    private @Nullable HttpClientSettings httpClientSettings;

    /** The REST client builder to start from, or {@code null} for {@link RestClient#builder()}. */
    private RestClient.@Nullable Builder restClientBuilder;

    /** Which calls are tagged with the entity in {@code http.client.requests}, or {@code null} for the default. */
    private @Nullable EntityTagPolicy entityTagPolicy;

    /** The observation convention, or {@code null} for {@link FederationClientRequestObservationConvention}. */
    private @Nullable ClientRequestObservationConvention observationConvention;

    /**
     * Use the builder method.
     */
    private Builder() {
    }

    /**
     * Sets the SSL bundle with the TLS settings. It cannot be combined with a trust store, an {@link SSLContext} or
     * trust all.
     *
     * @param sslBundle the SSL bundle
     * @return the builder
     */
    public @NonNull Builder sslBundle(final @NonNull SslBundle sslBundle) {
      this.sslBundle = Objects.requireNonNull(sslBundle, "sslBundle must not be null");
      return this;
    }

    /**
     * Sets the builder of the HTTP client, for example the application's {@link ClientHttpRequestFactoryBuilder}
     * bean. The default is {@link ClientHttpRequestFactoryBuilder#detect()}.
     *
     * @param requestFactoryBuilder the request factory builder
     * @return the builder
     */
    public @NonNull Builder requestFactoryBuilder(
        final @NonNull ClientHttpRequestFactoryBuilder<?> requestFactoryBuilder) {
      this.requestFactoryBuilder =
          Objects.requireNonNull(requestFactoryBuilder, "requestFactoryBuilder must not be null");
      return this;
    }

    /**
     * Sets the HTTP client settings to start from, for example the application's {@link HttpClientSettings} bean.
     * The builder's settings are put on top. The default is {@link HttpClientSettings#defaults()}.
     *
     * @param httpClientSettings the HTTP client settings
     * @return the builder
     */
    public @NonNull Builder httpClientSettings(final @NonNull HttpClientSettings httpClientSettings) {
      this.httpClientSettings = Objects.requireNonNull(httpClientSettings, "httpClientSettings must not be null");
      return this;
    }

    /**
     * Sets the REST client builder to start from, for example Spring Boot's {@link RestClient.Builder}, so that its
     * observations, tracing and customizers apply. The builder is cloned, and its request factory is replaced. The
     * default is {@link RestClient#builder()}.
     *
     * @param restClientBuilder the REST client builder
     * @return the builder
     */
    public @NonNull Builder restClientBuilder(final RestClient.@NonNull Builder restClientBuilder) {
      this.restClientBuilder = Objects.requireNonNull(restClientBuilder, "restClientBuilder must not be null");
      return this;
    }

    /**
     * Sets which calls are tagged with the entity identifier as {@code client.name} in {@code http.client.requests}.
     * The default is {@link EntityTagPolicy#defaults()}.
     *
     * @param entityTagPolicy the policy
     * @return the builder
     */
    public @NonNull Builder entityTagPolicy(final @NonNull EntityTagPolicy entityTagPolicy) {
      this.entityTagPolicy = Objects.requireNonNull(entityTagPolicy, "entityTagPolicy must not be null");
      return this;
    }

    /**
     * Sets the observation convention of the {@link RestClient}, which replaces the
     * {@link FederationClientRequestObservationConvention}. For example,
     * {@link org.springframework.http.client.observation.DefaultClientRequestObservationConvention} gives the host of
     * the URL as {@code client.name}. The {@link #entityTagPolicy(EntityTagPolicy)} is then not used.
     *
     * @param observationConvention the observation convention
     * @return the builder
     */
    public @NonNull Builder observationConvention(
        final @NonNull ClientRequestObservationConvention observationConvention) {
      this.observationConvention =
          Objects.requireNonNull(observationConvention, "observationConvention must not be null");
      return this;
    }

    /** {@inheritDoc} */
    @Override
    protected @NonNull Builder self() {
      return this;
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull RestClientFederationClient build() {
      final ClientHttpRequestFactoryBuilder<?> factoryBuilder = this.requestFactoryBuilder != null
          ? this.requestFactoryBuilder
          : ClientHttpRequestFactoryBuilder.detect();
      final HttpClientSettings base = this.httpClientSettings != null
          ? this.httpClientSettings
          : HttpClientSettings.defaults();
      final boolean jdk = factoryBuilder instanceof JdkClientHttpRequestFactoryBuilder;
      final boolean apache = APACHE_PRESENT && factoryBuilder instanceof HttpComponentsClientHttpRequestFactoryBuilder;
      final String library = factoryBuilder.getClass().getName();

      HttpClientSettings settings = base
          .withTimeouts(this.connectTimeout(base), this.readTimeout(base))
          .withRedirects(HttpRedirects.FOLLOW);
      final SslBundle bundle = this.createSslBundle(base.sslBundle(), jdk);
      if (bundle != null) {
        settings = settings.withSslBundle(bundle);
        if (bundle instanceof ContextSslBundle && REACTOR_BUILDER.equals(library)) {
          log.warn("The TLS settings are not applied to Reactor Netty, which cannot use an SSLContext; "
              + "give them as an SSL bundle");
        }
      }

      ClientHttpRequestFactoryBuilder<?> configured = factoryBuilder;
      if (this.isTrustAll() || !this.isHostnameVerification()) {
        if (apache) {
          configured = ApacheTlsStrategies.withoutHostnameCheck(factoryBuilder);
        }
        else if (!jdk) {
          log.warn("Host names are still checked by the HTTP client of {}; turn the check off on its "
              + "ClientHttpRequestFactoryBuilder", JETTY_BUILDER.equals(library) ? "Jetty" : library);
        }
      }
      final RestClient.Builder restClient = this.restClientBuilder != null
          ? this.restClientBuilder.clone()
          : RestClient.builder();
      restClient.requestFactory(configured.build(settings))
          .observationConvention(this.observationConvention != null
              ? this.observationConvention
              : new FederationClientRequestObservationConvention(this.entityTagPolicy));
      return new RestClientFederationClient(restClient.build(), this.createCacheSettings(), this.getListeners(),
          this.getClientAuthentication());
    }

    /**
     * Gives the connect timeout: the builder's if set, otherwise that of the settings, otherwise the default.
     *
     * @param base the settings to start from
     * @return the connect timeout
     */
    private @NonNull Duration connectTimeout(final @NonNull HttpClientSettings base) {
      return !this.isConnectTimeoutSet() && base.connectTimeout() != null
          ? base.connectTimeout()
          : this.getConnectTimeout();
    }

    /**
     * Gives the read timeout: the builder's if set, otherwise that of the settings, otherwise the default.
     *
     * @param base the settings to start from
     * @return the read timeout
     */
    private @NonNull Duration readTimeout(final @NonNull HttpClientSettings base) {
      return !this.isReadTimeoutSet() && base.readTimeout() != null
          ? base.readTimeout()
          : this.getReadTimeout();
    }

    /**
     * Creates the SSL bundle from the TLS settings.
     *
     * @param baseBundle the SSL bundle of the settings to start from, or {@code null}
     * @param jdk whether the HTTP client of the JDK is used, which leaves the host name check to the trust manager
     * @return the SSL bundle, or {@code null} to use that of the settings to start from
     * @throws IllegalStateException if settings that cannot be combined are set
     */
    private @Nullable SslBundle createSslBundle(final @Nullable SslBundle baseBundle, final boolean jdk) {
      final KeyStore trustStore = this.getTrustStore();
      final boolean skipHostnameInTrustManager = jdk && !this.isHostnameVerification() && !this.isTrustAll();
      if (this.sslBundle != null) {
        if (trustStore != null || this.getSslContext() != null || this.isTrustAll()) {
          throw new IllegalStateException("An SSL bundle cannot be combined with a trust store, an SSLContext or "
              + "trust all");
        }
        if (skipHostnameInTrustManager) {
          throw new IllegalStateException(
              "Host name verification cannot be turned off with an SSL bundle for the HTTP client of the JDK");
        }
        return this.sslBundle;
      }
      if (skipHostnameInTrustManager && (this.getSslContext() != null || trustStore == null && baseBundle != null)) {
        throw new IllegalStateException("Host name verification cannot be turned off with an SSLContext or an SSL "
            + "bundle for the HTTP client of the JDK");
      }
      final SSLContext context = this.createSslContext(jdk);
      if (context == null) {
        return null;
      }
      if (trustStore != null && this.getSslContext() == null && !this.isTrustAll() && !skipHostnameInTrustManager) {
        return SslBundle.of(SslStoreBundle.of(null, null, trustStore));
      }
      return new ContextSslBundle(context);
    }
  }

  /**
   * An SSL bundle made from an {@link SSLContext}. HTTP clients that create their TLS connections from
   * {@link SslBundle#createSslContext()} use the context. Its managers are those of the JDK, since they cannot be
   * taken from the context.
   */
  private static final class ContextSslBundle implements SslBundle {

    /** The SSL context. */
    private final SSLContext context;

    /**
     * Constructor.
     *
     * @param context the SSL context
     */
    ContextSslBundle(final @NonNull SSLContext context) {
      this.context = context;
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull SslStoreBundle getStores() {
      return SslStoreBundle.NONE;
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull SslBundleKey getKey() {
      return SslBundleKey.NONE;
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull SslOptions getOptions() {
      return SslOptions.NONE;
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull String getProtocol() {
      return this.context.getProtocol();
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull SslManagerBundle getManagers() {
      try {
        final TrustManagerFactory trustManagers =
            TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagers.init((KeyStore) null);
        return SslManagerBundle.from(trustManagers);
      }
      catch (final GeneralSecurityException e) {
        throw new IllegalStateException("The trust managers of the JDK cannot be created", e);
      }
    }

    /** {@inheritDoc} */
    @Override
    public @NonNull SSLContext createSslContext() {
      return this.context;
    }
  }

}
