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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * A response from an {@link EntityConfigurationEndpoint}, to be written by the HTTP server.
 *
 * @param status the HTTP status
 * @param contentType the content type, or {@code null} if there is no body
 * @param headers other headers, by name
 * @param body the body, or {@code null} for none
 * @author Martin Lindström
 */
public record EntityConfigurationResponse(int status, @Nullable String contentType,
    @NonNull Map<String, String> headers, @Nullable String body) {

  /**
   * Constructor.
   *
   * @param status the HTTP status
   * @param contentType the content type, or {@code null} if there is no body
   * @param headers other headers, by name
   * @param body the body, or {@code null} for none
   */
  public EntityConfigurationResponse {
    headers = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(headers,
        "headers must not be null")));
  }

}
