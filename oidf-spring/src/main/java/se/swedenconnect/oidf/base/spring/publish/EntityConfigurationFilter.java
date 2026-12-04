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
package se.swedenconnect.oidf.base.spring.publish;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.filter.OncePerRequestFilter;
import se.swedenconnect.oidf.base.publish.EntityConfigurationEndpoint;
import se.swedenconnect.oidf.base.publish.EntityConfigurationResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * A servlet filter that serves Entity Configurations at {@code /.well-known/openid-federation} with an
 * {@link EntityConfigurationEndpoint}, and passes on every request that the endpoint does not serve.
 * <p>
 * The endpoint is public, so the filter is registered before the Spring Security filter chain.
 * </p>
 * <p>
 * If the endpoint fails unexpectedly, the filter logs it and answers with
 * {@link EntityConfigurationEndpoint#serverError()}, so that the failure does not reach the servlet container.
 * </p>
 *
 * @author Martin Lindström
 */
public class EntityConfigurationFilter extends OncePerRequestFilter {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(EntityConfigurationFilter.class);

  /** The endpoint. */
  private final EntityConfigurationEndpoint endpoint;

  /**
   * Constructor.
   *
   * @param endpoint the endpoint
   */
  public EntityConfigurationFilter(final @NonNull EntityConfigurationEndpoint endpoint) {
    this.endpoint = Objects.requireNonNull(endpoint, "endpoint must not be null");
  }

  /**
   * Serves the request with the endpoint or passes it on if the endpoint does not serve its path. The path is the
   * full request path, including the context path. The endpoint decides whether the path is one of its own; requests
   * for other paths are passed on.
   */
  @Override
  protected void doFilterInternal(final @NonNull HttpServletRequest request,
      final @NonNull HttpServletResponse response, final @NonNull FilterChain filterChain)
      throws ServletException, IOException {
    EntityConfigurationResponse result;
    try {
      result = this.endpoint.handle(request.getMethod(), request.getRequestURI());
    }
    catch (final Exception e) {
      log.warn("Failed to serve the Entity Configuration at {}: {}", request.getRequestURI(), e.getMessage(), e);
      result = EntityConfigurationEndpoint.serverError();
    }
    if (result == null) {
      filterChain.doFilter(request, response);
      return;
    }
    response.setStatus(result.status());
    result.headers().forEach(response::setHeader);
    if (result.contentType() != null) {
      response.setContentType(result.contentType());
    }
    if (result.body() != null) {
      final byte[] body = result.body().getBytes(StandardCharsets.UTF_8);
      response.setContentLength(body.length);
      response.getOutputStream().write(body);
    }
  }

}
