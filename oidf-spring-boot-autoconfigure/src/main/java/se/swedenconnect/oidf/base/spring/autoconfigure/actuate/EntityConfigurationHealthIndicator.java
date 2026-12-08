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

import org.jspecify.annotations.NonNull;
import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Reports the Entity Configuration of each of the application's entities that publishes one: its entity identifier,
 * {@code iat} and {@code exp}, the signing key, the published keys, and each trust mark with its issuer, {@code exp},
 * last fetch and last failure.
 * <p>
 * The status is {@code DOWN} when signing has been tried and an entity has no valid Entity Configuration,
 * {@link OidfHealthStatus#WARNING} when a trust mark is missing or the latest signing failed while the previous Entity
 * Configuration is still served, and {@code UP} otherwise. An Entity Configuration is signed at its first request,
 * which may need a hardware security module, so before that the entity is reported with {@code not-signed-yet} and
 * does not count as down.
 * </p>
 *
 * @author Martin Lindström
 */
public class EntityConfigurationHealthIndicator extends AbstractHealthIndicator {

  /** The entities that publish their Entity Configuration. */
  private final List<FederationEntity> entities;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param entities the entities; those that do not publish their Entity Configuration are left out
   * @param clockSettings the clock settings
   */
  public EntityConfigurationHealthIndicator(final @NonNull List<FederationEntity> entities,
      final @NonNull ClockSettings clockSettings) {
    super("The health check of the Entity Configurations failed");
    this.entities = Objects.requireNonNull(entities, "entities must not be null").stream()
        .filter(e -> e.getProvider() != null)
        .toList();
    this.clockSettings = Objects.requireNonNull(clockSettings, "clockSettings must not be null");
  }

  /** {@inheritDoc} */
  @Override
  protected void doHealthCheck(final Health.@NonNull Builder builder) {
    final Instant now = this.clockSettings.now();
    boolean down = false;
    boolean warning = false;
    final Map<String, Object> details = new LinkedHashMap<>();
    for (final FederationEntity entity : this.entities) {
      final EntityConfigurationProvider.Status status = Objects.requireNonNull(entity.getProvider()).getStatus();
      final Map<String, Object> state = EntityConfigurationState.of(entity, status);
      final EntityConfigurationJwt current = status.entityConfiguration();
      if (current == null
          ? status.signingFailure() != null
          : !current.getExpirationTime().isAfter(now)) {
        down = true;
      }
      warning |= status.signingFailure() != null
          || status.trustMarks().stream().anyMatch(t -> t.trustMark() == null);
      details.put(entity.getName(), state);
    }
    builder.withDetail("entities", details)
        .status(down ? Status.DOWN : warning ? OidfHealthStatus.WARNING : Status.UP);
  }

}
