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
package se.swedenconnect.oidf.base.spring.autoconfigure.entity;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.publish.EntityConfigurationEndpoint.CacheControlConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.ValidatableProperties;

import java.time.Duration;
import java.util.Objects;

/**
 * The settings for the publishing of the Entity Configurations of all entities, under {@code oidf.publishing}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class PublishingProperties implements ValidatableProperties {

  /** The property that holds these settings. */
  public static final String PROPERTY = OidfConfigurationProperties.PREFIX + ".publishing";

  /**
   * Whether the servlet filter that serves the Entity Configurations is registered. Set it to false to serve them from
   * a controller of the application's own, with the EntityConfigurationEndpoint bean.
   */
  private boolean registerFilter = true;

  /**
   * How the Cache-Control header is set. The default is until-expiration.
   */
  private @NonNull CacheControlType cacheControl = CacheControlType.UNTIL_EXPIRATION;

  /**
   * The max-age for cache-control max-age.
   */
  private @Nullable Duration maxAge;

  /**
   * Checks the settings: a max-age for cache-control max-age.
   *
   * @param property the full property that holds these settings, {@value #PROPERTY}
   * @throws IllegalArgumentException if the settings are not valid
   */
  @Override
  public void validate(final @NonNull String property) throws IllegalArgumentException {
    if (this.cacheControl == CacheControlType.MAX_AGE && this.maxAge == null) {
      throw new IllegalArgumentException("%s.max-age is required with cache-control max-age".formatted(property));
    }
  }

  /**
   * Tells whether the servlet filter is registered.
   *
   * @return whether the filter is registered
   */
  public boolean isRegisterFilter() {
    return this.registerFilter;
  }

  /**
   * Sets whether the servlet filter is registered.
   *
   * @param registerFilter whether the filter is registered
   */
  public void setRegisterFilter(final boolean registerFilter) {
    this.registerFilter = registerFilter;
  }

  /**
   * Gets how the Cache-Control header is set.
   *
   * @return the setting
   */
  public @NonNull CacheControlType getCacheControl() {
    return this.cacheControl;
  }

  /**
   * Sets how the Cache-Control header is set.
   *
   * @param cacheControl the setting
   */
  public void setCacheControl(final @NonNull CacheControlType cacheControl) {
    this.cacheControl = cacheControl;
  }

  /**
   * Gets the max-age.
   *
   * @return the max-age, or {@code null} if not set
   */
  public @Nullable Duration getMaxAge() {
    return this.maxAge;
  }

  /**
   * Sets the max-age.
   *
   * @param maxAge the max-age
   */
  public void setMaxAge(final @Nullable Duration maxAge) {
    this.maxAge = maxAge;
  }

  /**
   * Gives the library's cache control for a setting.
   *
   * @param type the setting
   * @param maxAge the max-age, required for {@link CacheControlType#MAX_AGE}
   * @return the cache control
   */
  static @NonNull CacheControlConfiguration toCacheControl(final @NonNull CacheControlType type,
      final @Nullable Duration maxAge) {
    return switch (type) {
      case UNTIL_EXPIRATION -> CacheControlConfiguration.untilExpiration();
      case MAX_AGE -> CacheControlConfiguration.maxAge(Objects.requireNonNull(maxAge));
      case NO_STORE -> CacheControlConfiguration.noStore();
    };
  }

}
