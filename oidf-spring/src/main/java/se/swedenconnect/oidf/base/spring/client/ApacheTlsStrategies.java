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

import org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy;
import org.apache.hc.client5.http.ssl.HostnameVerificationPolicy;
import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;
import org.apache.hc.core5.reactor.ssl.SSLBufferMode;
import org.jspecify.annotations.NonNull;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpComponentsClientHttpRequestFactoryBuilder;
import org.springframework.boot.ssl.SslOptions;

import javax.net.ssl.SSLContext;
import java.security.NoSuchAlgorithmException;

/**
 * TLS settings for Apache HttpClient that Spring Boot's {@link HttpComponentsClientHttpRequestFactoryBuilder} does
 * not have. The class is only loaded when Apache HttpClient is on the class path.
 *
 * @author Martin Lindström
 */
final class ApacheTlsStrategies {

  /**
   * No instances.
   */
  private ApacheTlsStrategies() {
  }

  /**
   * Gives a request factory builder whose HTTP client does not check the host names of TLS servers. The certificates
   * are checked as the SSL bundle says, or with the trusted certificates of the JDK when there is no bundle.
   *
   * @param builder the request factory builder for Apache HttpClient
   * @return the request factory builder
   */
  static @NonNull ClientHttpRequestFactoryBuilder<?> withoutHostnameCheck(
      final @NonNull ClientHttpRequestFactoryBuilder<?> builder) {
    return ((HttpComponentsClientHttpRequestFactoryBuilder) builder).withTlsSocketStrategyFactory(bundle -> {
      final SslOptions options = bundle != null ? bundle.getOptions() : SslOptions.NONE;
      return new DefaultClientTlsStrategy(bundle != null ? bundle.createSslContext() : defaultContext(),
          options.getEnabledProtocols(), options.getCiphers(), SSLBufferMode.STATIC, HostnameVerificationPolicy.CLIENT,
          NoopHostnameVerifier.INSTANCE);
    });
  }

  /**
   * Gives the default SSL context of the JDK.
   *
   * @return the SSL context
   */
  private static @NonNull SSLContext defaultContext() {
    try {
      return SSLContext.getDefault();
    }
    catch (final NoSuchAlgorithmException e) {
      throw new IllegalStateException("The default SSLContext cannot be created", e);
    }
  }

}
