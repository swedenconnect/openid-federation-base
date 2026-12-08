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
package se.swedenconnect.oidf.base.spring.autoconfigure.peer;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collection;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The application's {@link PeerRegistryCustomizer}s by registry name.
 *
 * @author Martin Lindström
 */
class PeerRegistryCustomizers {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(PeerRegistryCustomizers.class);

  /** The customizers by registry name. */
  private final Map<String, PeerRegistryCustomizer> customizers;

  /**
   * Constructor. A customizer whose name matches no registry is logged at WARN and not used.
   *
   * @param customizers the application's customizers
   * @param registryNames the names of the configured registries
   * @throws IllegalStateException if two customizers are for the same registry
   */
  PeerRegistryCustomizers(final @NonNull Collection<PeerRegistryCustomizer> customizers,
      final @NonNull Set<String> registryNames) throws IllegalStateException {
    final Map<String, PeerRegistryCustomizer> map = new HashMap<>();
    Objects.requireNonNull(customizers, "customizers must not be null");
    for (final PeerRegistryCustomizer customizer : customizers) {
      final String name = Objects.requireNonNull(customizer.getRegistryName(), "registry name must not be null");
      if (!registryNames.contains(name)) {
        log.warn("The PeerRegistryCustomizer for '{}' matches no registry in {}.registries, it is not used", name,
            PeersProperties.PROPERTY);
        continue;
      }
      if (map.put(name, customizer) != null) {
        throw new IllegalStateException("There are two PeerRegistryCustomizer beans for the registry '%s'"
            .formatted(name));
      }
    }
    this.customizers = Map.copyOf(map);
  }

  /**
   * Gets the customizer of a registry.
   *
   * @param name the name of the registry
   * @return the customizer, or {@code null} if the registry has none
   */
  @Nullable PeerRegistryCustomizer get(final @NonNull String name) {
    return this.customizers.get(name);
  }

}
