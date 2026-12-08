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

/**
 * Settings that can check themselves, for example a group of settings nested in a properties class, which is checked
 * when the properties class that holds it checks its own.
 *
 * @author Martin Lindström
 */
public interface ValidatableProperties {

  /**
   * Checks the settings.
   *
   * @param property the full property that holds this object, for example {@code oidf.entities.op.keys}, with which
   *     the messages start
   * @throws IllegalArgumentException if the settings are not valid
   */
  void validate(@NonNull String property) throws IllegalArgumentException;

}
