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

import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;

/**
 * The health settings, under {@code oidf.health}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class HealthProperties {

  /** The property that holds these settings. */
  public static final String PROPERTY = OidfConfigurationProperties.PREFIX + ".health";

  /**
   * Whether the starter adds the health status WARNING to the status order as a default, which the application's own
   * management.endpoint.health.status.order overrides.
   */
  private boolean statusDefaults = true;

  /**
   * Tells whether the status order is added as a default.
   *
   * @return whether it is added
   */
  public boolean isStatusDefaults() {
    return this.statusDefaults;
  }

  /**
   * Sets whether the status order is added as a default.
   *
   * @param statusDefaults whether it is added
   */
  public void setStatusDefaults(final boolean statusDefaults) {
    this.statusDefaults = statusDefaults;
  }

}
