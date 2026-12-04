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

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.builder.EntityConfigurationBuilder;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The content of an entity's Entity Configuration that is set by the application: everything except {@code iat},
 * {@code exp}, {@code jwks} and {@code trust_marks}, which are added when the Entity Configuration is built and
 * signed. The template is given to an {@link EntityConfigurationBuilder} or to an
 * {@link EntityConfigurationProvider}.
 * <p>
 * A template knows no role, and one Entity Configuration can hold metadata for several Entity Types, for example an
 * OpenID Provider and an OAuth Authorization Server under one entity identifier. The template is immutable, and makes
 * the same checks as {@link EntityConfigurationBuilder} when it is created.
 * </p>
 *
 * @author Martin Lindström
 */
public final class EntityConfigurationTemplate {

  /** The entity identifier. */
  private final EntityID entityId;

  /** The Immediate Superiors. */
  private final @Nullable List<EntityID> authorityHints;

  /** The Trust Anchors trusted by the entity. */
  private final @Nullable List<EntityID> trustAnchorHints;

  /** The metadata by Entity Type. */
  private final Map<EntityType, Map<String, Object>> metadata;

  /** The trusted issuers by trust mark type. */
  private final Map<String, List<EntityID>> trustMarkIssuers;

  /** The owners by trust mark type. */
  private final Map<String, TrustMarkOwner> trustMarkOwners;

  /** Claims of one's own. */
  private final Map<String, Object> claims;

  /** The names of the claims of one's own that are critical. */
  private final Set<String> criticalClaims;

  /**
   * Constructor.
   *
   * @param entityId the entity identifier
   * @param authorityHints the {@code authority_hints} claim, or {@code null}
   * @param trustAnchorHints the {@code trust_anchor_hints} claim, or {@code null}
   * @param metadata the metadata by Entity Type, or {@code null} for no metadata
   * @param trustMarkIssuers the {@code trust_mark_issuers} claim by trust mark type (Trust Anchor only), or
   *     {@code null}
   * @param trustMarkOwners the {@code trust_mark_owners} claim by trust mark type (Trust Anchor only), or
   *     {@code null}
   * @param claims claims of one's own, which must not have the name of a defined claim, or {@code null}
   * @param criticalClaims the names of the claims of one's own that are listed in {@code crit}, or {@code null}
   * @throws IllegalArgumentException if a value is not valid, a critical claim is not among the claims, or the
   *     values do not make a valid Entity Configuration
   */
  public EntityConfigurationTemplate(final @NonNull EntityID entityId, final @Nullable List<EntityID> authorityHints,
      final @Nullable List<EntityID> trustAnchorHints, final @Nullable Map<EntityType, Map<String, Object>> metadata,
      final @Nullable Map<String, List<EntityID>> trustMarkIssuers,
      final @Nullable Map<String, TrustMarkOwner> trustMarkOwners, final @Nullable Map<String, Object> claims,
      final @Nullable Set<String> criticalClaims) {

    this.entityId = Objects.requireNonNull(entityId, "entityId must not be null");
    this.authorityHints = authorityHints != null ? List.copyOf(authorityHints) : null;
    this.trustAnchorHints = trustAnchorHints != null ? List.copyOf(trustAnchorHints) : null;
    final Map<EntityType, Map<String, Object>> metadataCopy = new LinkedHashMap<>();
    if (metadata != null) {
      metadata.forEach((type, value) -> metadataCopy.put(Objects.requireNonNull(type, "Entity Type must not be null"),
          copy(Objects.requireNonNull(value, "metadata of %s must not be null".formatted(type)))));
    }
    this.metadata = Collections.unmodifiableMap(metadataCopy);
    this.trustMarkIssuers = copy(trustMarkIssuers);
    this.trustMarkOwners = copy(trustMarkOwners);
    this.claims = copy(claims);
    this.criticalClaims = criticalClaims != null
        ? Collections.unmodifiableSet(new LinkedHashSet<>(criticalClaims))
        : Set.of();

    this.claims.forEach((name, value) -> {
      if (value == null) {
        throw new IllegalArgumentException("The claim %s has no value".formatted(name));
      }
    });
    for (final String name : this.criticalClaims) {
      if (!this.claims.containsKey(name)) {
        throw new IllegalArgumentException("The critical claim %s is not among the claims".formatted(name));
      }
    }
    try {
      new EntityConfigurationBuilder(this).jwks(new JWKSet()).build();
    }
    catch (final IllegalStateException e) {
      throw new IllegalArgumentException(e.getMessage(), e);
    }
  }

  /**
   * Gets the entity identifier.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Gets the {@code authority_hints} claim.
   *
   * @return the Immediate Superiors, or {@code null}
   */
  public @Nullable List<EntityID> getAuthorityHints() {
    return this.authorityHints;
  }

  /**
   * Gets the {@code trust_anchor_hints} claim.
   *
   * @return the Trust Anchors, or {@code null}
   */
  public @Nullable List<EntityID> getTrustAnchorHints() {
    return this.trustAnchorHints;
  }

  /**
   * Gets the metadata by Entity Type.
   *
   * @return the metadata, which may be empty
   */
  public @NonNull Map<EntityType, Map<String, Object>> getMetadata() {
    return this.metadata;
  }

  /**
   * Gets the {@code trust_mark_issuers} claim by trust mark type.
   *
   * @return the trusted issuers, which may be empty
   */
  public @NonNull Map<String, List<EntityID>> getTrustMarkIssuers() {
    return this.trustMarkIssuers;
  }

  /**
   * Gets the {@code trust_mark_owners} claim by trust mark type.
   *
   * @return the owners, which may be empty
   */
  public @NonNull Map<String, TrustMarkOwner> getTrustMarkOwners() {
    return this.trustMarkOwners;
  }

  /**
   * Gets the claims of one's own.
   *
   * @return the claims, which may be empty
   */
  public @NonNull Map<String, Object> getClaims() {
    return this.claims;
  }

  /**
   * Gets the names of the claims of one's own that are listed in {@code crit}.
   *
   * @return the claim names, which may be empty
   */
  public @NonNull Set<String> getCriticalClaims() {
    return this.criticalClaims;
  }

  /**
   * Gives an unmodifiable copy of a map that keeps the order of its entries.
   *
   * @param map the map, or {@code null}
   * @param <K> the key type
   * @param <V> the value type
   * @return the copy, which is empty if the map is {@code null}
   */
  private static <K, V> @NonNull Map<K, V> copy(final @Nullable Map<K, V> map) {
    return map != null ? Collections.unmodifiableMap(new LinkedHashMap<>(map)) : Map.of();
  }

}
