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
package se.swedenconnect.oidf.base;

import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.client.CacheSettings;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link ClockSettings}.
 *
 * @author Martin Lindström
 */
class ClockSettingsTest {

  private static final Instant NOW = Instant.parse("2026-11-19T12:00:00Z");

  private final ClockSettings settings = ClockSettings.defaults().withClock(Clock.fixed(NOW, ZoneOffset.UTC));

  @Test
  void defaults() {
    final ClockSettings defaults = ClockSettings.defaults();
    assertThat(defaults.clock().getZone()).isEqualTo(ZoneOffset.UTC);
    assertThat(defaults.clockSkew()).isEqualTo(Duration.ofSeconds(15));
  }

  @Test
  void nullGivesDefaults() {
    assertThat(new CacheSettings(null, Map.of(), CacheSettings.DEFAULT_TIME_TO_LIVE,
        CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE, CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE,
        CacheSettings.DEFAULT_REFRESH_FACTOR, CacheSettings.DEFAULT_REFRESH_PERIOD, CacheSettings.DEFAULT_RETRY_DELAY,
        null).clockSettings())
        .isEqualTo(ClockSettings.defaults());
    assertThat(CacheSettings.none().clockSettings()).isEqualTo(ClockSettings.defaults());
  }

  @Test
  void withMethods() {
    final ClockSettings changed = this.settings.withClockSkew(Duration.ofSeconds(30));
    assertThat(changed.clockSkew()).isEqualTo(Duration.ofSeconds(30));
    assertThat(changed.now()).isEqualTo(NOW);
    assertThat(this.settings.clockSkew()).isEqualTo(Duration.ofSeconds(15));
  }

  @Test
  void isExpired() {
    assertThat(this.settings.isExpired(NOW.plusSeconds(1))).isFalse();
    assertThat(this.settings.isExpired(NOW)).isFalse();
    assertThat(this.settings.isExpired(NOW.minusSeconds(15))).isFalse();
    assertThat(this.settings.isExpired(NOW.minusSeconds(16))).isTrue();
  }

  @Test
  void isInFuture() {
    assertThat(this.settings.isInFuture(NOW.minusSeconds(1))).isFalse();
    assertThat(this.settings.isInFuture(NOW.plusSeconds(15))).isFalse();
    assertThat(this.settings.isInFuture(NOW.plusSeconds(16))).isTrue();
  }

  @Test
  void zeroClockSkew() {
    final ClockSettings strict = this.settings.withClockSkew(Duration.ZERO);
    assertThat(strict.isExpired(NOW.minusSeconds(1))).isTrue();
    assertThat(strict.isInFuture(NOW.plusSeconds(1))).isTrue();
  }

  @Test
  void negativeClockSkewFails() {
    assertThatThrownBy(() -> this.settings.withClockSkew(Duration.ofSeconds(-1)))
        .isInstanceOf(IllegalArgumentException.class);
  }

}
