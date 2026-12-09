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
package se.swedenconnect.oidf.base.spring.autoconfigure.audit;

import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;

/**
 * The audit settings, under {@code oidf.audit}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class AuditProperties {

  /** The property that holds these settings. */
  public static final String PROPERTY = OidfConfigurationProperties.PREFIX + ".audit";

  /**
   * Whether the federation events are turned into audit events, when spring-audit-support is on the class path.
   */
  private boolean enabled = true;

  /**
   * Tells whether the federation events are turned into audit events.
   *
   * @return whether they are
   */
  public boolean isEnabled() {
    return this.enabled;
  }

  /**
   * Sets whether the federation events are turned into audit events.
   *
   * @param enabled whether they are
   */
  public void setEnabled(final boolean enabled) {
    this.enabled = enabled;
  }

}
