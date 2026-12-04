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

import org.jspecify.annotations.NonNull;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import se.swedenconnect.oidf.base.publish.EntityConfigurationEndpoint;
import se.swedenconnect.oidf.base.publish.EntityConfigurationResponse;

import java.util.Objects;

/**
 * Turns the response of an {@link EntityConfigurationEndpoint} into a {@link ResponseEntity}, for an application that
 * serves the Entity Configuration from a controller instead of with {@link EntityConfigurationFilter}.
 * <p>
 * The controller gives the endpoint the HTTP method and the full request path ({@code request.getRequestURI()}), and
 * answers 404 if the endpoint gives no response.
 * </p>
 *
 * @author Martin Lindström
 */
public final class EntityConfigurationResponseUtils {

  /**
   * Hidden constructor.
   */
  private EntityConfigurationResponseUtils() {
  }

  /**
   * Turns an endpoint response into a {@link ResponseEntity}.
   *
   * @param response the endpoint response
   * @return the response entity
   */
  public static @NonNull ResponseEntity<String> toResponseEntity(final @NonNull EntityConfigurationResponse response) {
    Objects.requireNonNull(response, "response must not be null");
    final HttpHeaders headers = new HttpHeaders();
    response.headers().forEach(headers::set);
    if (response.contentType() != null) {
      headers.setContentType(MediaType.parseMediaType(response.contentType()));
    }
    return ResponseEntity.status(response.status()).headers(headers).body(response.body());
  }

}
