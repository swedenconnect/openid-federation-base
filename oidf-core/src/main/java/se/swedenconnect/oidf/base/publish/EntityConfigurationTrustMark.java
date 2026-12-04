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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;

import java.time.Duration;
import java.util.Objects;

/**
 * A trust mark that an {@link EntityConfigurationProvider} fetches from its issuer and includes in the Entity
 * Configuration, with the rule for when it is fetched again.
 * <p>
 * The trust mark is fetched again after the refresh interval, at the given factor of the trust mark's lifetime
 * ({@code exp} minus {@code iat}), or, if both are given, at the earlier of the two. A factor has no effect for a trust
 * mark without {@code exp}. With neither, the trust mark is only fetched again when it has expired.
 * </p>
 *
 * @param issuer the trust mark issuer
 * @param trustMarkType the trust mark type
 * @param refreshInterval the time after a fetch when the trust mark is fetched again, or {@code null}
 * @param refreshFactor the factor of the trust mark's lifetime, greater than 0 and less than 1, after its
 *     {@code iat} when it is fetched again, or {@code null}
 * @author Martin Lindström
 */
public record EntityConfigurationTrustMark(@NonNull EntityID issuer, @NonNull String trustMarkType,
    @Nullable Duration refreshInterval, @Nullable Double refreshFactor) {

  /**
   * Constructor.
   *
   * @param issuer the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param refreshInterval the time after a fetch when the trust mark is fetched again, or {@code null}
   * @param refreshFactor the factor of the trust mark's lifetime, greater than 0 and less than 1, after its
   *     {@code iat} when it is fetched again, or {@code null}
   * @throws IllegalArgumentException if the issuer is not a valid entity identifier, the trust mark type is empty,
   *     the interval is not positive, or the factor is out of range
   */
  public EntityConfigurationTrustMark {
    try {
      EntityIdentifierUtils.validate(Objects.requireNonNull(issuer, "issuer must not be null"));
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new IllegalArgumentException("Invalid issuer: " + e.getMessage(), e);
    }
    if (Objects.requireNonNull(trustMarkType, "trustMarkType must not be null").isBlank()) {
      throw new IllegalArgumentException("trustMarkType must not be empty");
    }
    if (refreshInterval != null && (refreshInterval.isNegative() || refreshInterval.isZero())) {
      throw new IllegalArgumentException("refreshInterval must be positive");
    }
    if (refreshFactor != null && !(refreshFactor > 0 && refreshFactor < 1)) {
      throw new IllegalArgumentException("refreshFactor must be greater than 0 and less than 1");
    }
  }

}
