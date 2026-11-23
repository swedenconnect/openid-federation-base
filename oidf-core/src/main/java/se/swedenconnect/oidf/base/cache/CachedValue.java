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
package se.swedenconnect.oidf.base.cache;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Objects;

/**
 * A parsed value from a {@link FederationFetchCache}, with the metadata of its entry. The value is missing when the
 * last fetch failed and there is no valid value; the metadata then gives the error and when a new fetch may be made.
 *
 * @param value the value, or {@code null} if there is no valid value
 * @param metadata the metadata of the entry
 * @param <T> the type of the value
 * @author Martin Lindström
 */
public record CachedValue<T>(@Nullable T value, @NonNull CacheEntryMetadata metadata) {

  /**
   * Constructor.
   *
   * @param value the value, or {@code null} if there is no valid value
   * @param metadata the metadata of the entry
   */
  public CachedValue {
    Objects.requireNonNull(metadata, "metadata must not be null");
  }

}
