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
package se.swedenconnect.oidf.base.spring.autoconfigure;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Picks the primary item among named items of one kind, such as trust contexts or entities, for the auto-configuration.
 * With one item, it is primary. With several, exactly one must be marked as primary.
 *
 * @author Martin Lindström
 */
public final class PrimaryItems {

  // Hidden
  private PrimaryItems() {
  }

  /**
   * Reads the names of the items under a property, in the order of the configuration. It is read from the
   * environment, so that it can be used before the properties are bound, for example to register bean definitions.
   *
   * @param environment the environment
   * @param property the property that holds the items as a map by name
   * @return the names
   */
  public static @NonNull List<String> names(final @NonNull Environment environment, final @NonNull String property) {
    return Binder.get(environment)
        .bind(property, Bindable.mapOf(String.class, Object.class))
        .map(items -> List.copyOf(items.keySet()))
        .orElse(List.of());
  }

  /**
   * Reads a boolean setting from the environment, bound as the properties are, so that the same spellings and values
   * are accepted.
   *
   * @param environment the environment
   * @param property the property
   * @return the value, {@code false} if it is not set
   */
  public static boolean flag(final @NonNull Environment environment, final @NonNull String property) {
    return Binder.get(environment).bind(property, Boolean.class).orElse(false);
  }

  /**
   * Reads the names of the items under a property, in the order of the configuration, and whether each has
   * {@code primary: true}.
   *
   * @param environment the environment
   * @param property the property that holds the items as a map by name
   * @return whether each item is marked as primary, by name
   */
  public static @NonNull Map<String, Boolean> primaryFlags(final @NonNull Environment environment,
      final @NonNull String property) {
    final Map<String, Boolean> flags = new LinkedHashMap<>();
    names(environment, property)
        .forEach(name -> flags.put(name, flag(environment, property + "." + name + ".primary")));
    return flags;
  }

  /**
   * Picks the primary item.
   *
   * @param primaryFlags whether each item is marked as primary, by name, in the order of the configuration
   * @param property the property that holds the items, for the message
   * @param kind what the items are, in plural, for the message, for example "trust contexts"
   * @return the name of the primary item, or {@code null} if there are no items
   * @throws IllegalStateException if there are several items and not exactly one is marked as primary
   */
  public static @Nullable String select(final @NonNull Map<String, Boolean> primaryFlags,
      final @NonNull String property, final @NonNull String kind) {
    Objects.requireNonNull(primaryFlags, "primaryFlags must not be null");
    if (primaryFlags.isEmpty()) {
      return null;
    }
    final List<String> marked = primaryFlags.entrySet().stream()
        .filter(entry -> Boolean.TRUE.equals(entry.getValue()))
        .map(Map.Entry::getKey)
        .toList();
    if (primaryFlags.size() == 1) {
      return primaryFlags.keySet().iterator().next();
    }
    if (marked.isEmpty()) {
      throw new IllegalStateException("%s: several %s and none is primary".formatted(property, kind));
    }
    if (marked.size() > 1) {
      throw new IllegalStateException("%s: several %s are primary: %s".formatted(property, kind, marked));
    }
    return marked.getFirst();
  }

}
