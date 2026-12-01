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
package se.swedenconnect.oidf.base.model;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.EntityConfigurationClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.SubordinateStatementClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;

import java.util.List;
import java.util.Map;

/**
 * An Entity Configuration: an Entity Statement that an entity issues about itself, where {@code iss} and {@code sub}
 * are the same (OpenID Federation 1.0, Sections 3.1.1 and 3.1.2).
 * <p>
 * A {@code registration_policy} claim, which OpenID Federation Registration Policy 1.0 does not allow in an Entity
 * Configuration, is ignored and logged.
 * </p>
 *
 * @author Martin Lindström
 */
public class EntityConfigurationJwt extends EntityStatementJwt {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(EntityConfigurationJwt.class);

  /** The claims. */
  private final EntityConfigurationClaimsSet claimsSet;

  /**
   * Constructor.
   *
   * @param jwt the signed JWT
   * @throws FederationValidationException if the JWT is not a valid Entity Configuration
   */
  public EntityConfigurationJwt(final @NonNull SignedJWT jwt) throws FederationValidationException {
    super(jwt);
    this.claimsSet = this.parseClaimsSet(EntityConfigurationClaimsSet::new);
    this.checkCommonEntityIds();
    checkEntityIds(this.claimsSet.getAuthorityHints(), "authority_hints");
    checkEntityIds(this.claimsSet.getTrustAnchorHints(), "trust_anchor_hints");
    final Map<String, List<EntityID>> issuers = this.claimsSet.getTrustMarkIssuers();
    if (issuers != null) {
      for (final List<EntityID> entityIds : issuers.values()) {
        checkEntityIds(entityIds, "trust_mark_issuers");
      }
    }
    final Map<String, TrustMarkOwner> owners = this.claimsSet.getTrustMarkOwners();
    if (owners != null) {
      for (final TrustMarkOwner owner : owners.values()) {
        checkEntityId(owner.subject(), "trust_mark_owners");
      }
    }
    parseTrustMarks(this.claimsSet.getTrustMarkEntries());
    if (this.claimsSet.getClaim(SubordinateStatementClaimsSet.REGISTRATION_POLICY_CLAIM_NAME) != null) {
      log.info("The Entity Configuration of {} has a registration_policy claim, which is not allowed there "
          + "and is ignored", this.claimsSet.getIssuer());
    }
  }

  /**
   * Parses an Entity Configuration.
   *
   * @param jwt the compact JWT
   * @return the Entity Configuration
   * @throws FederationValidationException if the JWT is not a valid Entity Configuration
   */
  public static @NonNull EntityConfigurationJwt parse(final @NonNull String jwt) throws FederationValidationException {
    return new EntityConfigurationJwt(parseSignedJwt(jwt));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull EntityConfigurationClaimsSet claims() {
    return this.claimsSet;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull EntityConfigurationClaimsSet getClaimsSet() {
    return this.copyClaimsSet(EntityConfigurationClaimsSet::new);
  }

  /**
   * Gets the trust marks of the {@code trust_marks} claim, parsed from the claims set. They were checked when the
   * Entity Configuration was parsed, but are not verified.
   *
   * @return the trust marks, or {@code null}
   */
  public @Nullable List<TrustMarkJwt> getTrustMarks() {
    return parseValidated(() -> parseTrustMarks(this.claimsSet.getTrustMarkEntries()));
  }

}
