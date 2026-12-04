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

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.EntityConfigurationClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.SubordinateStatementClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkEntry;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;
import se.swedenconnect.oidf.base.publish.EntityConfigurationTemplate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Builder for the claims set of an Entity Configuration (OpenID Federation 1.0, Sections 3.1.1 and 3.1.2), for an
 * entity in any role. The claims set is signed with the entity's Federation Entity Keys by a
 * {@link FederationStatementSigner}.
 * <p>
 * The builder knows no role. The Javadoc of each method tells which roles the claim is for. The builder checks only
 * what holds for every Entity Configuration: that {@code trust_anchor_hints} is only set together with
 * {@code authority_hints}, that a claim set with {@link #claim(String, Object)} does not have the name of a defined
 * claim, that the {@code registration_policy} claim of OpenID Federation Registration Policy 1.0 is not included, and
 * the structure of the claims set. That a leaf entity or an Intermediate Entity has {@code authority_hints} is the
 * responsibility of the application.
 * </p>
 * <p>
 * The {@code jwks} claim is required and is set with {@link #jwks(JWKSet)}. The {@code iat} claim is the time from the
 * clock, and {@code exp} is {@code iat} plus the lifetime. The {@code authority_hints} and {@code trust_anchor_hints}
 * claims are never written as empty arrays.
 * </p>
 *
 * @author Martin Lindström
 */
public final class EntityConfigurationBuilder
    extends AbstractEntityStatementBuilder<EntityConfigurationBuilder, EntityConfigurationClaimsSet> {

  /** The claims that must not be included in an Entity Configuration. */
  private static final Set<String> FORBIDDEN_CLAIM_NAMES =
      Set.of(SubordinateStatementClaimsSet.REGISTRATION_POLICY_CLAIM_NAME);

  /** The entity identifier, both {@code iss} and {@code sub}. */
  private final EntityID entityId;

  /** The entity's Federation Entity Keys. */
  private @Nullable JWKSet jwks;

  /** The Immediate Superiors. */
  private @Nullable List<EntityID> authorityHints;

  /** The Trust Anchors trusted by the entity. */
  private @Nullable List<EntityID> trustAnchorHints;

  /** The trust marks. */
  private final List<TrustMarkJwt> trustMarks = new ArrayList<>();

  /** The trusted issuers by trust mark type. */
  private final Map<String, List<EntityID>> trustMarkIssuers = new LinkedHashMap<>();

  /** The owners by trust mark type. */
  private final Map<String, TrustMarkOwner> trustMarkOwners = new LinkedHashMap<>();

  /**
   * Constructor.
   *
   * @param entityId the entity identifier
   * @throws IllegalArgumentException if the entity identifier is not valid
   */
  public EntityConfigurationBuilder(final @NonNull EntityID entityId) {
    this.entityId = checkEntityId(entityId, "entityId");
  }

  /**
   * Constructor taking the values of a template. The {@code jwks} claim, the trust marks and the lifetime are set
   * with the methods of the builder.
   *
   * @param template the template
   */
  public EntityConfigurationBuilder(final @NonNull EntityConfigurationTemplate template) {
    this(Objects.requireNonNull(template, "template must not be null").getEntityId());
    this.authorityHints(template.getAuthorityHints());
    this.trustAnchorHints(template.getTrustAnchorHints());
    template.getMetadata().forEach(this::metadata);
    template.getTrustMarkIssuers().forEach(this::trustMarkIssuers);
    template.getTrustMarkOwners().forEach(this::trustMarkOwner);
    template.getClaims().forEach((name, value) -> {
      if (template.getCriticalClaims().contains(name)) {
        this.criticalClaim(name, value);
      }
      else {
        this.claim(name, value);
      }
    });
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull EntityConfigurationBuilder self() {
    return this;
  }

  /**
   * Sets the {@code jwks} claim, the entity's Federation Entity Keys, normally
   * {@link se.swedenconnect.oidf.base.keys.FederationEntityKeys#getJwkSet()}. Only the public keys are included.
   *
   * @param jwks the keys
   * @return this builder
   */
  public @NonNull EntityConfigurationBuilder jwks(final @NonNull JWKSet jwks) {
    this.jwks = Objects.requireNonNull(jwks, "jwks must not be null").toPublicJWKSet();
    return this;
  }

  /**
   * Sets the {@code authority_hints} claim, the Immediate Superiors of the entity (leaf entities and Intermediate
   * Entities, and a Trust Anchor that is subordinate to another entity).
   *
   * @param authorityHints the Immediate Superiors, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the list is empty or holds an invalid entity identifier
   */
  public @NonNull EntityConfigurationBuilder authorityHints(final @Nullable List<EntityID> authorityHints) {
    this.authorityHints = checkEntityIds(authorityHints, "authorityHints");
    return this;
  }

  /**
   * Sets the {@code trust_anchor_hints} claim, the Trust Anchors trusted by the entity (entities with
   * {@code authority_hints}).
   *
   * @param trustAnchorHints the Trust Anchors, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the list is empty or holds an invalid entity identifier
   */
  public @NonNull EntityConfigurationBuilder trustAnchorHints(final @Nullable List<EntityID> trustAnchorHints) {
    this.trustAnchorHints = checkEntityIds(trustAnchorHints, "trustAnchorHints");
    return this;
  }

  /**
   * Adds a trust mark to the {@code trust_marks} claim (any role). A trust mark is normally obtained from its issuer
   * with {@link se.swedenconnect.oidf.base.client.TrustMarkFetcher TrustMarkFetcher}, which fetches and checks it.
   *
   * @param trustMark the trust mark, issued for this entity
   * @return this builder
   * @throws IllegalArgumentException if the trust mark is issued for another entity
   */
  public @NonNull EntityConfigurationBuilder trustMark(final @NonNull TrustMarkJwt trustMark) {
    Objects.requireNonNull(trustMark, "trustMark must not be null");
    if (!this.entityId.equals(trustMark.getSubject())) {
      throw new IllegalArgumentException("The trust mark of type %s is issued for %s, not for %s"
          .formatted(trustMark.getTrustMarkType(), trustMark.getSubject(), this.entityId));
    }
    this.trustMarks.add(trustMark);
    return this;
  }

  /**
   * Sets the trusted issuers of a trust mark type in the {@code trust_mark_issuers} claim (Trust Anchor only).
   *
   * @param trustMarkType the trust mark type
   * @param issuers the trusted issuers, an empty list if anyone may issue the trust mark, or {@code null} to remove
   *     the trust mark type
   * @return this builder
   * @throws IllegalArgumentException if an issuer is not a valid entity identifier
   */
  public @NonNull EntityConfigurationBuilder trustMarkIssuers(final @NonNull String trustMarkType,
      final @Nullable List<EntityID> issuers) {
    Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    if (issuers == null) {
      this.trustMarkIssuers.remove(trustMarkType);
    }
    else {
      issuers.forEach(i -> checkEntityId(i, "issuers"));
      this.trustMarkIssuers.put(trustMarkType, List.copyOf(issuers));
    }
    return this;
  }

  /**
   * Sets the owner of a trust mark type in the {@code trust_mark_owners} claim (Trust Anchor only).
   *
   * @param trustMarkType the trust mark type
   * @param owner the owner, or {@code null} to remove the trust mark type
   * @return this builder
   * @throws IllegalArgumentException if the owner is not a valid entity identifier
   */
  public @NonNull EntityConfigurationBuilder trustMarkOwner(final @NonNull String trustMarkType,
      final @Nullable TrustMarkOwner owner) {
    Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    if (owner == null) {
      this.trustMarkOwners.remove(trustMarkType);
    }
    else {
      checkEntityId(owner.subject(), "owner");
      this.trustMarkOwners.put(trustMarkType, owner);
    }
    return this;
  }

  /**
   * Builds the claims set of the Entity Configuration.
   *
   * @throws IllegalStateException if {@code jwks} is not set, {@code trust_anchor_hints} is set without
   *     {@code authority_hints}, or the claims set is not valid
   */
  @Override
  public @NonNull EntityConfigurationClaimsSet build() {
    if (this.jwks == null) {
      throw new IllegalStateException("jwks is required in the Entity Configuration of " + this.entityId);
    }
    if (this.trustAnchorHints != null && this.authorityHints == null) {
      throw new IllegalStateException("trust_anchor_hints must not be set without authority_hints in the Entity "
          + "Configuration of " + this.entityId);
    }
    final Instant iat = this.now();
    final EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(this.entityId, Date.from(iat),
        Date.from(this.expirationTime(iat)), this.jwks);
    this.writeMetadata(claimsSet);
    claimsSet.setAuthorityHints(this.authorityHints);
    claimsSet.setTrustAnchorHints(this.trustAnchorHints);
    if (!this.trustMarks.isEmpty()) {
      claimsSet.setTrustMarkEntries(this.trustMarks.stream()
          .map(t -> new TrustMarkEntry(t.getTrustMarkType(), t.getSignedJWT()))
          .toList());
    }
    claimsSet.setTrustMarkIssuers(this.trustMarkIssuers.isEmpty() ? null : this.trustMarkIssuers);
    claimsSet.setTrustMarkOwners(this.trustMarkOwners.isEmpty() ? null : this.trustMarkOwners);
    this.writeClaims(claimsSet);
    checkStructure(claimsSet::validateRequiredClaimsPresence);
    return claimsSet;
  }

  /**
   * Gets the claims that must not be included in an Entity Configuration: {@code registration_policy}.
   */
  @Override
  protected @NonNull Set<String> getForbiddenClaimNames() {
    return FORBIDDEN_CLAIM_NAMES;
  }

  /**
   * Checks a list of entity identifiers.
   *
   * @param entityIds the entity identifiers, or {@code null}
   * @param name the name of the setting, for the error message
   * @return a copy of the list, or {@code null}
   * @throws IllegalArgumentException if the list is empty or holds an invalid entity identifier
   */
  private static @Nullable List<EntityID> checkEntityIds(final @Nullable List<EntityID> entityIds,
      final @NonNull String name) {
    if (entityIds == null) {
      return null;
    }
    if (entityIds.isEmpty()) {
      throw new IllegalArgumentException(name + " must not be empty");
    }
    entityIds.forEach(e -> checkEntityId(e, name));
    return List.copyOf(entityIds);
  }

}
