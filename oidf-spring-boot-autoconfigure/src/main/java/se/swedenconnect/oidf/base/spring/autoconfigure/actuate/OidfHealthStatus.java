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

import org.springframework.boot.health.contributor.Status;

/**
 * The health status of the OpenID Federation starter beyond Spring Boot's own.
 *
 * @author Martin Lindström
 */
public final class OidfHealthStatus {

  /**
   * Something failed, but the application still works, for example a trust mark that could not be renewed while the
   * current one is still valid. It is answered with HTTP 200, as Spring Boot does for a status without a mapping.
   */
  public static final Status WARNING = new Status("WARNING");

  // Hidden
  private OidfHealthStatus() {
  }

}
