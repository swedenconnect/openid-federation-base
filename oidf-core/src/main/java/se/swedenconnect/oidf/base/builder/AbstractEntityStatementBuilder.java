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
package se.swedenconnect.oidf.base.builder;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSet;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Base class for the builders of Entity Statements, Entity Configurations and Subordinate Statements (OpenID
 * Federation 1.0, Section 3.1). It holds the lifetime and the metadata.
 *
 * @param <B> the type of the builder
 * @param <T> the type of the built statement
 * @author Martin Lindström
 */
public abstract class AbstractEntityStatementBuilder<B extends AbstractEntityStatementBuilder<B, T>,
    T extends EntityStatementJwt> extends AbstractStatementBuilder<B, T> {

  /** The default lifetime of a statement, 7 days. */
  public static final Duration DEFAULT_LIFETIME = Duration.ofDays(7);

  /** The lifetime. */
  private Duration lifetime = DEFAULT_LIFETIME;

  /** The metadata by Entity Type. */
  private final Map<EntityType, Map<String, Object>> metadata = new LinkedHashMap<>();

  /**
   * Constructor.
   *
   * @param keys the keys that sign the statement
   */
  protected AbstractEntityStatementBuilder(final @NonNull FederationEntityKeys keys) {
    super(keys);
  }

  /**
   * Sets the lifetime of the statement, the time from {@code iat} to {@code exp}. Default is
   * {@link #DEFAULT_LIFETIME}.
   *
   * @param lifetime the lifetime
   * @return this builder
   * @throws IllegalArgumentException if the lifetime is not positive
   */
  public @NonNull B lifetime(final @NonNull Duration lifetime) {
    if (Objects.requireNonNull(lifetime, "lifetime must not be null").isNegative() || lifetime.isZero()) {
      throw new IllegalArgumentException("lifetime must be positive");
    }
    this.lifetime = lifetime;
    return this.self();
  }

  /**
   * Sets the metadata for an Entity Type. The metadata is written as given, so it holds exactly the parameters that
   * were assigned. The metadata builders of {@code nimbus-addons} give it with {@code buildMap()}, or with
   * {@code toMap()} for incomplete metadata. A statement may have metadata for several Entity Types.
   *
   * @param entityType the Entity Type
   * @param metadata the metadata, or {@code null} to remove the metadata for the Entity Type
   * @return this builder
   */
  public @NonNull B metadata(final @NonNull EntityType entityType, final @Nullable Map<String, Object> metadata) {
    Objects.requireNonNull(entityType, "entityType must not be null");
    if (metadata == null) {
      this.metadata.remove(entityType);
    }
    else {
      this.metadata.put(entityType, new LinkedHashMap<>(metadata));
    }
    return this.self();
  }

  /**
   * Gets the claim names of OpenID Federation 1.0, Section 3.1.
   */
  @Override
  protected @NonNull Set<String> getDefinedClaimNames() {
    return EntityStatementClaimsSet.getStandardClaimNames();
  }

  /**
   * Gets the expiration time for a statement with the given issue time.
   *
   * @param issueTime the issue time
   * @return the expiration time
   */
  protected @NonNull Instant expirationTime(final @NonNull Instant issueTime) {
    return issueTime.plus(this.lifetime);
  }

  /**
   * Writes the metadata to a claims set.
   *
   * @param claimsSet the claims set
   */
  protected void writeMetadata(final @NonNull EntityStatementClaimsSet claimsSet) {
    this.metadata.forEach(claimsSet::setMetadata);
  }

}
