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

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FetchError;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Helpers for the details of the health indicators, the info contributor and the endpoints.
 *
 * @author Martin Lindström
 */
final class Details {

  // Hidden
  private Details() {
  }

  /**
   * Gives the name of an enum constant in lower case with dashes, as in the configuration.
   *
   * @param value the constant, or {@code null}
   * @return the name, or {@code null}
   */
  static @Nullable String name(final @Nullable Enum<?> value) {
    return value != null ? value.name().toLowerCase(Locale.ROOT).replace('_', '-') : null;
  }

  /**
   * Gives a time as text.
   *
   * @param time the time, or {@code null}
   * @return the text, or {@code null}
   */
  static @Nullable String time(final @Nullable Instant time) {
    return time != null ? time.toString() : null;
  }

  /**
   * Gives the key identifiers of a JWK Set.
   *
   * @param keys the JWK Set
   * @return the key identifiers
   */
  static @NonNull List<String> keyIds(final @NonNull JWKSet keys) {
    return keys.getKeys().stream().map(JWK::getKeyID).toList();
  }

  /**
   * Gives a failure as a map with its time and message.
   *
   * @param time the time of the failure
   * @param error the error
   * @return the map
   */
  static @NonNull Map<String, Object> failure(final @Nullable Instant time, final @NonNull String error) {
    final Map<String, Object> failure = new LinkedHashMap<>();
    putIfSet(failure, "time", time(time));
    failure.put("error", error);
    return failure;
  }

  /**
   * Gives a fetch failure as a map with its time and message.
   *
   * @param time the time of the failure
   * @param error the error
   * @return the map
   */
  static @NonNull Map<String, Object> failure(final @Nullable Instant time, final @NonNull FetchError error) {
    return failure(time, error.message());
  }

  /**
   * Puts a value in a map if it is not {@code null}.
   *
   * @param map the map
   * @param key the key
   * @param value the value, or {@code null}
   */
  static void putIfSet(final @NonNull Map<String, Object> map, final @NonNull String key,
      final @Nullable Object value) {
    if (value != null) {
      map.put(key, value);
    }
  }

}
