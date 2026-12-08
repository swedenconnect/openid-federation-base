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

import java.time.Duration;

/**
 * The settings of the clock used in time checks, under {@code oidf.clock}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class ClockProperties {

  /**
   * The clock skew allowed in time checks. The default is 15 seconds.
   */
  private @NonNull Duration allowedSkew = Duration.ofSeconds(15);

  /**
   * Gets the clock skew allowed in time checks.
   *
   * @return the clock skew
   */
  public @NonNull Duration getAllowedSkew() {
    return this.allowedSkew;
  }

  /**
   * Sets the clock skew allowed in time checks.
   *
   * @param allowedSkew the clock skew
   */
  public void setAllowedSkew(final @NonNull Duration allowedSkew) {
    this.allowedSkew = allowedSkew;
  }

}
