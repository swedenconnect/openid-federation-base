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
package se.swedenconnect.oidf.base.spring.autoconfigure.actuate;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.ResolverKeyLoader;
import se.swedenconnect.oidf.base.spring.autoconfigure.resolver.ResolverProperties;
import se.swedenconnect.oidf.base.trust.resolution.ResolverTrustManager;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Reports the federation resolvers: for each, whether its keys are configured, the keys found through its trust
 * chains with their source and expiry, and the failures to obtain its keys at startup. The status is
 * {@link OidfHealthStatus#WARNING} when the keys of a resolver without configured keys could not be obtained at
 * startup and have not been found since, and {@code UP} otherwise.
 *
 * @author Martin Lindström
 */
public class ResolversHealthIndicator extends AbstractHealthIndicator {

  /** The resolver settings. */
  private final ResolverProperties properties;

  /** The trust manager of the resolvers' keys. */
  private final ResolverTrustManager trustManager;

  /** The loader of the keys at startup. */
  private final ResolverKeyLoader keyLoader;

  /**
   * Constructor.
   *
   * @param properties the resolver settings
   * @param trustManager the trust manager of the resolvers' keys
   * @param keyLoader the loader of the keys at startup
   */
  public ResolversHealthIndicator(final @NonNull ResolverProperties properties,
      final @NonNull ResolverTrustManager trustManager, final @NonNull ResolverKeyLoader keyLoader) {
    super("The health check of the federation resolvers failed");
    this.properties = Objects.requireNonNull(properties, "properties must not be null");
    this.trustManager = Objects.requireNonNull(trustManager, "trustManager must not be null");
    this.keyLoader = Objects.requireNonNull(keyLoader, "keyLoader must not be null");
  }

  /** {@inheritDoc} */
  @Override
  protected void doHealthCheck(final Health.@NonNull Builder builder) {
    final Map<EntityID, ResolverTrustManager.ResolverKeys> found = this.trustManager.getFoundKeys();
    final Map<String, String> failures = this.keyLoader.getStartupFailures();
    boolean warning = false;
    final Map<String, Object> resolvers = new LinkedHashMap<>();
    for (final ResolverProperties.Resolver resolver : this.properties.getResolvers()) {
      final String entityId = Objects.requireNonNull(resolver.getEntityId());
      final Map<String, Object> state = new LinkedHashMap<>();
      state.put("configured-keys", resolver.hasKeys());
      final ResolverTrustManager.ResolverKeys keys = found.get(new EntityID(entityId));
      if (keys != null) {
        final Map<String, Object> foundKeys = new LinkedHashMap<>();
        foundKeys.put("key-ids", Details.keyIds(keys.keys()));
        foundKeys.put("source", Details.name(keys.source()));
        foundKeys.put("expires-at", Details.time(keys.expirationTime()));
        state.put("found-keys", foundKeys);
      }
      final Map<String, String> startupFailures = new LinkedHashMap<>();
      failures.forEach((key, message) -> {
        if (key.startsWith(entityId + " ")) {
          startupFailures.put(key.substring(entityId.length() + 1), message);
        }
      });
      if (!startupFailures.isEmpty()) {
        state.put("startup-failures", startupFailures);
        warning |= !resolver.hasKeys() && keys == null;
      }
      resolvers.put(entityId, state);
    }
    builder.withDetail("resolvers", resolvers).status(warning ? OidfHealthStatus.WARNING : Status.UP);
  }

}
