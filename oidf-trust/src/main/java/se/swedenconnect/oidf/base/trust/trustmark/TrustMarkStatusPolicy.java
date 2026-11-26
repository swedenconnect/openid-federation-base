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
package se.swedenconnect.oidf.base.trust.trustmark;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.time.Duration;

/**
 * Decides whether the status of a trust mark is checked at the issuer's trust mark status endpoint (OpenID Federation
 * 1.0, Section 8.4), and how old a known status may be. The age of a status is judged by the {@code iat} of the
 * status response, so a cached response is used as long as it is young enough.
 *
 * @author Martin Lindström
 * @see TypeTrustMarkStatusPolicy
 */
@FunctionalInterface
public interface TrustMarkStatusPolicy {

  /** The longest age of a status of a trust mark without expiration time in the default policy, 24 hours. */
  Duration DEFAULT_MAX_STATUS_AGE = Duration.ofHours(24);

  /**
   * Gets the longest acceptable age of the status of a trust mark.
   *
   * @param trustMark the trust mark
   * @return the longest acceptable age, {@link Duration#ZERO} to ask the issuer every time, or {@code null} to not
   *     check the status
   */
  @Nullable Duration getMaxStatusAge(final @NonNull TrustMarkJwt trustMark);

  /**
   * Gets the default policy: the status of a trust mark without expiration time is checked, and may be
   * {@link #DEFAULT_MAX_STATUS_AGE} old, as OpenID Federation 1.0, Section 7.3, recommends a status mechanism for such
   * trust marks. The status of a trust mark with an expiration time is not checked.
   *
   * @return the default policy
   */
  static @NonNull TrustMarkStatusPolicy defaultPolicy() {
    return trustMark -> trustMark.getExpirationTime() == null ? DEFAULT_MAX_STATUS_AGE : null;
  }

}
