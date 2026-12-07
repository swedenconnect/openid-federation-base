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
package se.swedenconnect.oidf.base.spring.autoconfigure.core;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;

import java.time.Duration;

/**
 * The settings under {@code oidf.} that apply to all parts of the OpenID Federation configuration.
 *
 * @author Martin Lindström
 */
@ConfigurationProperties(OidfProperties.PREFIX)
public class OidfProperties {

  /** The prefix of the properties. */
  public static final String PREFIX = "oidf";

  /**
   * The settings of the clock used in time checks.
   */
  @NestedConfigurationProperty
  private @NonNull Clock clock = new Clock();

  /**
   * Gets the settings of the clock.
   *
   * @return the settings of the clock
   */
  public @NonNull Clock getClock() {
    return this.clock;
  }

  /**
   * Sets the settings of the clock.
   *
   * @param clock the settings of the clock
   */
  public void setClock(final @NonNull Clock clock) {
    this.clock = clock;
  }

  /**
   * The settings of the clock used in time checks.
   */
  public static class Clock {

    /**
     * The clock skew allowed in time checks. The default is 15 seconds.
     */
    private @Nullable Duration allowedSkew;

    /**
     * Gets the clock skew allowed in time checks.
     *
     * @return the clock skew, or {@code null} for the default
     */
    public @Nullable Duration getAllowedSkew() {
      return this.allowedSkew;
    }

    /**
     * Sets the clock skew allowed in time checks.
     *
     * @param allowedSkew the clock skew, or {@code null} for the default
     */
    public void setAllowedSkew(final @Nullable Duration allowedSkew) {
      this.allowedSkew = allowedSkew;
    }
  }

}
