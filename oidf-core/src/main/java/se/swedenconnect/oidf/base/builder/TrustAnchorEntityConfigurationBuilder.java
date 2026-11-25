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
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.nimbus.federation.EntityConfigurationClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Builder for the Entity Configuration of a Trust Anchor, with the {@code trust_mark_issuers} and
 * {@code trust_mark_owners} claims (OpenID Federation 1.0, Section 3.1.2).
 * <p>
 * A Trust Anchor normally has no Superiors, and then has neither {@code authority_hints} nor
 * {@code trust_anchor_hints}. A Trust Anchor that is also subordinate to another entity sets {@code authority_hints},
 * and may then set {@code trust_anchor_hints}.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustAnchorEntityConfigurationBuilder
    extends AbstractEntityConfigurationBuilder<TrustAnchorEntityConfigurationBuilder> {

  /** The trusted issuers by trust mark type. */
  private final Map<String, List<EntityID>> trustMarkIssuers = new LinkedHashMap<>();

  /** The owners by trust mark type. */
  private final Map<String, TrustMarkOwner> trustMarkOwners = new LinkedHashMap<>();

  /**
   * Constructor.
   *
   * @param entityId the entity identifier
   * @param keys the entity's Federation Entity Keys
   * @throws IllegalArgumentException if the entity identifier is not valid
   */
  public TrustAnchorEntityConfigurationBuilder(final @NonNull EntityID entityId,
      final @NonNull FederationEntityKeys keys) {
    super(entityId, keys);
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull TrustAnchorEntityConfigurationBuilder self() {
    return this;
  }

  /**
   * Sets the trusted issuers of a trust mark type in the {@code trust_mark_issuers} claim.
   *
   * @param trustMarkType the trust mark type
   * @param issuers the trusted issuers, an empty list if anyone may issue the trust mark, or {@code null} to remove
   *     the trust mark type
   * @return this builder
   * @throws IllegalArgumentException if an issuer is not a valid entity identifier
   */
  public @NonNull TrustAnchorEntityConfigurationBuilder trustMarkIssuers(final @NonNull String trustMarkType,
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
   * Sets the owner of a trust mark type in the {@code trust_mark_owners} claim.
   *
   * @param trustMarkType the trust mark type
   * @param owner the owner, or {@code null} to remove the trust mark type
   * @return this builder
   * @throws IllegalArgumentException if the owner is not a valid entity identifier
   */
  public @NonNull TrustAnchorEntityConfigurationBuilder trustMarkOwner(final @NonNull String trustMarkType,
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
   * Checks that {@code trust_anchor_hints} is only set together with {@code authority_hints}.
   */
  @Override
  protected void checkClaims() {
    if (this.hasTrustAnchorHints() && !this.hasAuthorityHints()) {
      throw new IllegalStateException("trust_anchor_hints must not be set for a Trust Anchor without Superiors");
    }
  }

  /**
   * Writes {@code trust_mark_issuers} and {@code trust_mark_owners}.
   */
  @Override
  protected void writeClaims(final @NonNull EntityConfigurationClaimsSet claimsSet) {
    claimsSet.setTrustMarkIssuers(this.trustMarkIssuers.isEmpty() ? null : this.trustMarkIssuers);
    claimsSet.setTrustMarkOwners(this.trustMarkOwners.isEmpty() ? null : this.trustMarkOwners);
  }

}
