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
package se.swedenconnect.oidf.base.publish;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Serves the Entity Configurations of one or more entities at {@code /.well-known/openid-federation} (OpenID
 * Federation 1.0, Section 9), each kept by an {@link EntityConfigurationProvider}.
 * <p>
 * The endpoint uses no servlet or framework types. It takes the HTTP method and the request path, and gives either
 * {@code null}, if the path is not served here, or a response for the HTTP server to write. So a servlet filter, a
 * controller, and any other HTTP server behave the same.
 * </p>
 * <p>
 * The path of an entity is the path of its entity identifier, without a trailing {@code /}, plus
 * {@code /.well-known/openid-federation}. For {@code https://example.com/rp} it is
 * {@code /rp/.well-known/openid-federation}. It is matched against the full request path, including any servlet
 * context path, and can be set for each entity, for example, behind a reverse proxy that changes the path. The host is
 * not matched, so two entities must not have the same path.
 * </p>
 * <p>
 * Only {@code GET} and {@code HEAD} are allowed, and query parameters are ignored. The response is the signed Entity
 * Configuration with the content type {@code application/entity-statement+jwt}, and a {@code Cache-Control} header
 * given by the {@link CacheControlConfiguration}. By default, its {@code max-age} is the time until the earliest
 * {@code exp} of the Entity Configuration and the trust marks in it. If there is no valid Entity Configuration, the
 * response is a {@code server_error} with status 500 (Section 8.9).
 * </p>
 *
 * @author Martin Lindström
 */
public class EntityConfigurationEndpoint {

  /** The well-known path, added to the path of the entity identifier. */
  public static final String WELL_KNOWN_PATH = "/.well-known/openid-federation";

  /** The content type for an Entity Configuration. */
  public static final String CONTENT_TYPE = "application/entity-statement+jwt";

  /** The content type for an error response. */
  private static final String ERROR_CONTENT_TYPE = "application/json";

  /** The body of the response when there is no valid Entity Configuration. */
  private static final String SERVER_ERROR_BODY =
      "{\"error\":\"server_error\",\"error_description\":\"The Entity Configuration is not available\"}";

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(EntityConfigurationEndpoint.class);

  /** The providers by path. */
  private final Map<String, EntityConfigurationProvider> providers;

  /** Gives the {@code Cache-Control} header. */
  private final CacheControlConfiguration cacheControl;

  /** The {@code Cache-Control} of the entities that override it, by path. */
  private final Map<String, CacheControlConfiguration> cacheControlOverrides;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param providers the providers, one per entity
   * @param pathOverrides request paths that replace the default path of an entity, by entity identifier, for example
   *     behind a reverse proxy that changes the path; {@code null} if every entity uses its default path
   * @param cacheControl gives the {@code Cache-Control} header, or {@code null} for
   *     {@link CacheControlConfiguration#untilExpiration()}
   * @param cacheControlOverrides the {@code Cache-Control} of entities that do not use {@code cacheControl}, by entity
   *     identifier; {@code null} if every entity uses {@code cacheControl}
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if there are no providers, two providers have the same path, a path override or
   *     a cache control override is given for an entity that has no provider, or a path override does not start with
   *     {@code /}
   */
  public EntityConfigurationEndpoint(final @NonNull List<EntityConfigurationProvider> providers,
      final @Nullable Map<EntityID, String> pathOverrides, final @Nullable CacheControlConfiguration cacheControl,
      final @Nullable Map<EntityID, CacheControlConfiguration> cacheControlOverrides,
      final @Nullable ClockSettings clockSettings) {
    if (Objects.requireNonNull(providers, "providers must not be null").isEmpty()) {
      throw new IllegalArgumentException("providers must not be empty");
    }
    final Map<EntityID, String> overrides = pathOverrides != null ? pathOverrides : Map.of();
    final Map<EntityID, CacheControlConfiguration> cacheOverrides =
        cacheControlOverrides != null ? cacheControlOverrides : Map.of();
    final Map<String, EntityConfigurationProvider> byPath = new LinkedHashMap<>();
    final Map<String, CacheControlConfiguration> cacheByPath = new LinkedHashMap<>();
    for (final EntityConfigurationProvider provider : providers) {
      final EntityID entityId = Objects.requireNonNull(provider, "provider must not be null").getEntityId();
      final String override = overrides.get(entityId);
      final String path = override != null ? checkPath(override) : defaultPath(entityId);
      final EntityConfigurationProvider other = byPath.put(path, provider);
      if (other != null) {
        throw new IllegalArgumentException("%s and %s have the same path %s"
            .formatted(other.getEntityId(), entityId, path));
      }
      final CacheControlConfiguration entityCacheControl = cacheOverrides.get(entityId);
      if (entityCacheControl != null) {
        cacheByPath.put(path, entityCacheControl);
      }
    }
    for (final EntityID entityId : overrides.keySet()) {
      if (providers.stream().noneMatch(p -> p.getEntityId().equals(entityId))) {
        throw new IllegalArgumentException(
            "A path override is given for %s, which has no provider".formatted(entityId));
      }
    }
    for (final EntityID entityId : cacheOverrides.keySet()) {
      if (providers.stream().noneMatch(p -> p.getEntityId().equals(entityId))) {
        throw new IllegalArgumentException(
            "A cache control override is given for %s, which has no provider".formatted(entityId));
      }
    }
    this.providers = Collections.unmodifiableMap(byPath);
    this.cacheControl = cacheControl != null ? cacheControl : CacheControlConfiguration.untilExpiration();
    this.cacheControlOverrides = Collections.unmodifiableMap(cacheByPath);
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Constructor for providers that are served at the paths of their entity identifiers, with
   * {@link CacheControlConfiguration#untilExpiration()}.
   *
   * @param providers the providers, one per entity
   * @throws IllegalArgumentException if there are no providers, or two providers have the same path
   */
  public EntityConfigurationEndpoint(final @NonNull List<EntityConfigurationProvider> providers) {
    this(providers, null, null, null, null);
  }

  /**
   * Gives the path where an entity's Entity Configuration is published: the path of the entity identifier, without a
   * trailing {@code /}, plus {@code /.well-known/openid-federation}.
   *
   * @param entityId the entity identifier
   * @return the path
   */
  public static @NonNull String defaultPath(final @NonNull EntityID entityId) {
    final String rawPath = URI.create(Objects.requireNonNull(entityId, "entityId must not be null").getValue())
        .getRawPath();
    String path = rawPath != null ? rawPath : "";
    while (path.endsWith("/")) {
      path = path.substring(0, path.length() - 1);
    }
    return path + WELL_KNOWN_PATH;
  }

  /**
   * Handles a request.
   *
   * @param method the HTTP method
   * @param path the full request path, without the query, as sent by the client (not decoded)
   * @return the response, or {@code null} if the path is not served by this endpoint
   */
  public @Nullable EntityConfigurationResponse handle(final @NonNull String method, final @NonNull String path) {
    Objects.requireNonNull(method, "method must not be null");
    final EntityConfigurationProvider provider = this.providers.get(Objects.requireNonNull(path,
        "path must not be null"));
    if (provider == null) {
      return null;
    }
    final boolean head = "HEAD".equals(method);
    if (!head && !"GET".equals(method)) {
      log.debug("{} request for the Entity Configuration of {} at {} is not allowed", method,
          provider.getEntityId(), path);
      return new EntityConfigurationResponse(405, null, Map.of("Allow", "GET, HEAD"), null);
    }
    final EntityConfigurationJwt jwt;
    try {
      jwt = provider.get();
    }
    catch (final FederationSigningException e) {
      log.debug("Answering 500 at {}, there is no valid Entity Configuration for {}: {}", path,
          provider.getEntityId(), e.getMessage());
      final EntityConfigurationResponse error = serverError();
      return head ? new EntityConfigurationResponse(error.status(), error.contentType(), error.headers(), null) : error;
    }
    final String cacheControl = this.cacheControlOverrides.getOrDefault(path, this.cacheControl)
        .headerValue(jwt, this.clockSettings.now());
    log.debug("Serving the Entity Configuration of {} at {} ({}), issued at {}, Cache-Control {}",
        provider.getEntityId(), path, method, jwt.getIssueTime(), cacheControl);
    return new EntityConfigurationResponse(200, CONTENT_TYPE, Map.of("Cache-Control", cacheControl),
        head ? null : jwt.serialize());
  }

  /**
   * Gives the response when the Entity Configuration cannot be served: a {@code server_error} with status 500
   * (OpenID Federation 1.0, Section 8.9) and {@code Cache-Control: no-store}. It is also for an HTTP server that
   * catches an unexpected failure of {@link #handle(String, String)}.
   *
   * @return the response
   */
  public static @NonNull EntityConfigurationResponse serverError() {
    return new EntityConfigurationResponse(500, ERROR_CONTENT_TYPE, Map.of("Cache-Control", "no-store"),
        SERVER_ERROR_BODY);
  }

  /**
   * Checks a path that overrides the default path.
   *
   * @param path the path
   * @return the path
   * @throws IllegalArgumentException if the path does not start with {@code /}, or has a query or fragment
   */
  private static @NonNull String checkPath(final @NonNull String path) {
    if (!Objects.requireNonNull(path, "path must not be null").startsWith("/") || path.contains("?")
        || path.contains("#")) {
      throw new IllegalArgumentException("The path %s must start with / and have no query or fragment"
          .formatted(path));
    }
    return path;
  }

  /**
   * Gives the value of the {@code Cache-Control} header of a response with an Entity Configuration.
   */
  @FunctionalInterface
  public interface CacheControlConfiguration {

    /**
     * Gives the value of the {@code Cache-Control} header.
     *
     * @param entityConfiguration the Entity Configuration that is served
     * @param now the current time
     * @return the header value
     */
    @NonNull String headerValue(@NonNull EntityConfigurationJwt entityConfiguration, @NonNull Instant now);

    /**
     * Gives {@code max-age} as the time until the earliest {@code exp} of the Entity Configuration and the trust marks
     * in it. This is the default.
     *
     * @return the cache control
     */
    static @NonNull CacheControlConfiguration untilExpiration() {
      return (entityConfiguration, now) -> "max-age=" + secondsUntilExpiration(entityConfiguration, now);
    }

    /**
     * Gives a fixed {@code max-age}, but never longer than the time until the earliest {@code exp} of the Entity
     * Configuration and the trust marks in it.
     *
     * @param maxAge the maximum age
     * @return the cache control
     * @throws IllegalArgumentException if the maximum age is negative
     */
    static @NonNull CacheControlConfiguration maxAge(final @NonNull Duration maxAge) {
      if (Objects.requireNonNull(maxAge, "maxAge must not be null").isNegative()) {
        throw new IllegalArgumentException("maxAge must not be negative");
      }
      return (entityConfiguration, now) -> "max-age="
          + Math.min(maxAge.toSeconds(), secondsUntilExpiration(entityConfiguration, now));
    }

    /**
     * Gives {@code no-store}, so that the Entity Configuration is not cached.
     *
     * @return the cache control
     */
    static @NonNull CacheControlConfiguration noStore() {
      return (entityConfiguration, now) -> "no-store";
    }

    /**
     * Gives the whole seconds until the earliest {@code exp} of an Entity Configuration and the trust marks in it.
     *
     * @param entityConfiguration the Entity Configuration
     * @param now the current time
     * @return the seconds, which are never negative
     */
    private static long secondsUntilExpiration(final @NonNull EntityConfigurationJwt entityConfiguration,
        final @NonNull Instant now) {
      Instant exp = entityConfiguration.getExpirationTime();
      final List<TrustMarkJwt> trustMarks = entityConfiguration.getTrustMarks();
      if (trustMarks != null) {
        for (final TrustMarkJwt trustMark : trustMarks) {
          final Instant trustMarkExp = trustMark.getExpirationTime();
          if (trustMarkExp != null && trustMarkExp.isBefore(exp)) {
            exp = trustMarkExp;
          }
        }
      }
      return Math.max(0, Duration.between(now, exp).toSeconds());
    }
  }

}
