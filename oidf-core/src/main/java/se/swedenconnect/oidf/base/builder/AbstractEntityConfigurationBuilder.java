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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.EntityConfigurationClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.SubordinateStatementClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkEntry;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Base class for the Entity Configuration builders, one for each role of an entity (OpenID Federation 1.0, Sections
 * 3.1.1 and 3.1.2). The {@code jwks} claim is the published keys of the {@link FederationEntityKeys}, which also sign
 * the Entity Configuration.
 * <p>
 * The {@code authority_hints} and {@code trust_anchor_hints} claims are never written as empty arrays. The
 * {@code registration_policy} claim of OpenID Federation Registration Policy 1.0 must not be included in an Entity
 * Configuration, and is rejected.
 * </p>
 *
 * @param <B> the type of the builder
 * @author Martin Lindström
 */
public abstract class AbstractEntityConfigurationBuilder<B extends AbstractEntityConfigurationBuilder<B>>
    extends AbstractEntityStatementBuilder<B, EntityConfigurationJwt> {

  /** The claims that must not be included in an Entity Configuration. */
  private static final Set<String> FORBIDDEN_CLAIM_NAMES =
      Set.of(SubordinateStatementClaimsSet.REGISTRATION_POLICY_CLAIM_NAME);

  /** The entity identifier, both {@code iss} and {@code sub}. */
  private final EntityID entityId;

  /** The Immediate Superiors. */
  private @Nullable List<EntityID> authorityHints;

  /** The Trust Anchors trusted by the entity. */
  private @Nullable List<EntityID> trustAnchorHints;

  /** The trust marks. */
  private final List<TrustMarkJwt> trustMarks = new ArrayList<>();

  /**
   * Constructor.
   *
   * @param entityId the entity identifier
   * @param keys the entity's Federation Entity Keys
   * @throws IllegalArgumentException if the entity identifier is not valid
   */
  protected AbstractEntityConfigurationBuilder(final @NonNull EntityID entityId,
      final @NonNull FederationEntityKeys keys) {
    super(keys);
    this.entityId = checkEntityId(entityId, "entityId");
  }

  /**
   * Sets the {@code authority_hints} claim, the Immediate Superiors of the entity.
   *
   * @param authorityHints the Immediate Superiors, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the list is empty or holds an invalid entity identifier
   */
  public @NonNull B authorityHints(final @Nullable List<EntityID> authorityHints) {
    this.authorityHints = checkEntityIds(authorityHints, "authorityHints");
    return this.self();
  }

  /**
   * Sets the {@code trust_anchor_hints} claim, the Trust Anchors trusted by the entity.
   *
   * @param trustAnchorHints the Trust Anchors, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the list is empty or holds an invalid entity identifier
   */
  public @NonNull B trustAnchorHints(final @Nullable List<EntityID> trustAnchorHints) {
    this.trustAnchorHints = checkEntityIds(trustAnchorHints, "trustAnchorHints");
    return this.self();
  }

  /**
   * Adds a trust mark to the {@code trust_marks} claim. A trust mark is normally obtained from its issuer with
   * {@link se.swedenconnect.oidf.base.client.TrustMarkFetcher TrustMarkFetcher}, which fetches and checks it.
   *
   * @param trustMark the trust mark, issued for this entity
   * @return this builder
   * @throws IllegalArgumentException if the trust mark is issued for another entity
   */
  public @NonNull B trustMark(final @NonNull TrustMarkJwt trustMark) {
    Objects.requireNonNull(trustMark, "trustMark must not be null");
    if (!this.entityId.equals(trustMark.getSubject())) {
      throw new IllegalArgumentException("The trust mark of type %s is issued for %s, not for %s"
          .formatted(trustMark.getTrustMarkType(), trustMark.getSubject(), this.entityId));
    }
    this.trustMarks.add(trustMark);
    return this.self();
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull EntityConfigurationJwt build() throws FederationSigningException {
    this.checkClaims();
    final Instant iat = this.now();
    final EntityConfigurationClaimsSet claimsSet = new EntityConfigurationClaimsSet(this.entityId, Date.from(iat),
        Date.from(this.expirationTime(iat)), this.getKeys().getJwkSet());
    this.writeMetadata(claimsSet);
    claimsSet.setAuthorityHints(this.authorityHints);
    claimsSet.setTrustAnchorHints(this.trustAnchorHints);
    if (!this.trustMarks.isEmpty()) {
      claimsSet.setTrustMarkEntries(this.trustMarks.stream()
          .map(t -> new TrustMarkEntry(t.getTrustMarkType(), t.getSignedJWT()))
          .toList());
    }
    this.writeClaims(claimsSet);
    return toStatement(EntityConfigurationJwt::new,
        this.sign(toJwtClaimsSet(claimsSet), EntityStatementJwt.TYPE));
  }

  /**
   * Gets the entity identifier.
   *
   * @return the entity identifier
   */
  protected @NonNull EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Tells whether the {@code authority_hints} claim is set.
   *
   * @return {@code true} if the entity has Immediate Superiors
   */
  protected boolean hasAuthorityHints() {
    return this.authorityHints != null;
  }

  /**
   * Tells whether the {@code trust_anchor_hints} claim is set.
   *
   * @return {@code true} if the claim is set
   */
  protected boolean hasTrustAnchorHints() {
    return this.trustAnchorHints != null;
  }

  /**
   * Checks the rules of the role before the Entity Configuration is built.
   *
   * @throws IllegalStateException if a rule is not met
   */
  protected abstract void checkClaims();

  /**
   * Writes the claims of the role to the claims set. The default writes nothing.
   *
   * @param claimsSet the claims set
   */
  protected void writeClaims(final @NonNull EntityConfigurationClaimsSet claimsSet) {
  }

  /**
   * Checks a list of entity identifiers.
   *
   * @param entityIds the entity identifiers, may be {@code null}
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

  /**
   * Gets the claims that must not be included in an Entity Configuration: {@code registration_policy}.
   */
  @Override
  protected @NonNull Set<String> getForbiddenClaimNames() {
    return FORBIDDEN_CLAIM_NAMES;
  }

}
