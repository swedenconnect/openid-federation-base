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
import se.swedenconnect.oidf.base.model.TrustMarkDelegationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkClaimsSet;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Objects;
import java.util.Set;

/**
 * Builder for a trust mark (OpenID Federation 1.0, Section 7.1), signed with the issuer's Federation Entity Keys.
 * <p>
 * A trust mark has no default lifetime. The caller must choose one of {@link #lifetime(Duration)},
 * {@link #expirationTime(Instant)} and {@link #noExpiration()}, so that a trust mark that never expires is always a
 * choice.
 * </p>
 * <p>
 * A delegation (Section 7.2) is checked against the trust mark: its {@code sub} must be the issuer, its
 * {@code trust_mark_type} must be the type of the trust mark, and the trust mark must not be valid longer than the
 * delegation. The signature of the delegation is not checked.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustMarkBuilder extends AbstractStatementBuilder<TrustMarkBuilder, TrustMarkJwt> {

  /** The claims of Section 7.1. */
  private static final Set<String> DEFINED_CLAIM_NAMES = Set.of(TrustMarkClaimsSet.ISS_CLAIM_NAME,
      TrustMarkClaimsSet.SUB_CLAIM_NAME, TrustMarkClaimsSet.TRUST_MARK_TYPE_CLAIM_NAME,
      TrustMarkClaimsSet.IAT_CLAIM_NAME, TrustMarkClaimsSet.LOGO_URI_CLAIM_NAME, TrustMarkClaimsSet.EXP_CLAIM_NAME,
      TrustMarkClaimsSet.REF_CLAIM_NAME, TrustMarkClaimsSet.DELEGATION_CLAIM_NAME);

  /** The issuer. */
  private final EntityID issuer;

  /** The entity the trust mark is issued for. */
  private final EntityID subject;

  /** The trust mark type. */
  private final String trustMarkType;

  /** The lifetime, if chosen. */
  private @Nullable Duration lifetime;

  /** The expiration time, if chosen. */
  private @Nullable Instant expirationTime;

  /** Whether no expiration is chosen. */
  private boolean noExpiration;

  /** The {@code logo_uri}. */
  private @Nullable URI logoUri;

  /** The {@code ref}. */
  private @Nullable URI ref;

  /** The delegation. */
  private @Nullable TrustMarkDelegationJwt delegation;

  /**
   * Constructor.
   *
   * @param issuer the trust mark issuer
   * @param subject the entity the trust mark is issued for
   * @param trustMarkType the trust mark type
   * @param keys the issuer's Federation Entity Keys, which sign the trust mark
   * @throws IllegalArgumentException if an entity identifier is not valid, or the trust mark type is empty
   */
  public TrustMarkBuilder(final @NonNull EntityID issuer, final @NonNull EntityID subject,
      final @NonNull String trustMarkType, final @NonNull FederationEntityKeys keys) {
    super(keys);
    this.issuer = checkEntityId(issuer, "issuer");
    this.subject = checkEntityId(subject, "subject");
    if (Objects.requireNonNull(trustMarkType, "trustMarkType must not be null").isBlank()) {
      throw new IllegalArgumentException("trustMarkType must not be empty");
    }
    this.trustMarkType = trustMarkType;
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull TrustMarkBuilder self() {
    return this;
  }

  /**
   * Gets the claim names of OpenID Federation 1.0, Section 7.1.
   */
  @Override
  protected @NonNull Set<String> getDefinedClaimNames() {
    return DEFINED_CLAIM_NAMES;
  }

  /**
   * Gives the trust mark an {@code exp} the given time after {@code iat}. Replaces an earlier choice of expiration.
   *
   * @param lifetime the lifetime
   * @return this builder
   * @throws IllegalArgumentException if the lifetime is not positive
   */
  public @NonNull TrustMarkBuilder lifetime(final @NonNull Duration lifetime) {
    if (Objects.requireNonNull(lifetime, "lifetime must not be null").isNegative() || lifetime.isZero()) {
      throw new IllegalArgumentException("lifetime must be positive");
    }
    this.clearExpiration();
    this.lifetime = lifetime;
    return this;
  }

  /**
   * Gives the trust mark a fixed {@code exp}, for example the end of an agreement with the subject. Replaces an
   * earlier choice of expiration.
   *
   * @param expirationTime the expiration time, which must be after the issue time when the trust mark is built
   * @return this builder
   */
  public @NonNull TrustMarkBuilder expirationTime(final @NonNull Instant expirationTime) {
    Objects.requireNonNull(expirationTime, "expirationTime must not be null");
    this.clearExpiration();
    this.expirationTime = expirationTime;
    return this;
  }

  /**
   * Gives the trust mark no {@code exp}, so that it is valid until its status says otherwise. Replaces an earlier
   * choice of expiration.
   *
   * @return this builder
   */
  public @NonNull TrustMarkBuilder noExpiration() {
    this.clearExpiration();
    this.noExpiration = true;
    return this;
  }

  /**
   * Sets the {@code logo_uri} claim.
   *
   * @param logoUri the logo URL, or {@code null} to remove the claim
   * @return this builder
   */
  public @NonNull TrustMarkBuilder logoUri(final @Nullable URI logoUri) {
    this.logoUri = logoUri;
    return this;
  }

  /**
   * Sets the {@code ref} claim.
   *
   * @param ref the URL of information about the trust mark, or {@code null} to remove the claim
   * @return this builder
   */
  public @NonNull TrustMarkBuilder ref(final @Nullable URI ref) {
    this.ref = ref;
    return this;
  }

  /**
   * Sets the {@code delegation} claim, for an issuer that is not the owner of the trust mark type.
   *
   * @param delegation the delegation from the owner, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the delegation is not issued to this issuer for this trust mark type
   */
  public @NonNull TrustMarkBuilder delegation(final @Nullable TrustMarkDelegationJwt delegation) {
    if (delegation != null) {
      if (!this.issuer.equals(delegation.getSubject())) {
        throw new IllegalArgumentException("The delegation is issued to %s, not to the issuer %s"
            .formatted(delegation.getSubject(), this.issuer));
      }
      if (!this.trustMarkType.equals(delegation.getTrustMarkType())) {
        throw new IllegalArgumentException("The delegation is for the trust mark type %s, not %s"
            .formatted(delegation.getTrustMarkType(), this.trustMarkType));
      }
    }
    this.delegation = delegation;
    return this;
  }

  /**
   * Builds and signs the trust mark.
   *
   * @throws IllegalStateException if no expiration is chosen, a fixed expiration time has passed, or the trust mark
   *     would be valid longer than its delegation
   */
  @Override
  public @NonNull TrustMarkJwt build() throws FederationSigningException {
    final Instant iat = this.now();
    final Instant exp = this.resolveExpirationTime(iat);
    this.checkDelegation(exp);

    final TrustMarkClaimsSet claimsSet =
        new TrustMarkClaimsSet(this.issuer, this.subject, this.trustMarkType, Date.from(iat));
    if (exp != null) {
      claimsSet.setDateClaim(TrustMarkClaimsSet.EXP_CLAIM_NAME, Date.from(exp));
    }
    claimsSet.setURIClaim(TrustMarkClaimsSet.LOGO_URI_CLAIM_NAME, this.logoUri);
    claimsSet.setURIClaim(TrustMarkClaimsSet.REF_CLAIM_NAME, this.ref);
    claimsSet.setDelegation(this.delegation == null ? null : this.delegation.serialize());
    return toStatement(TrustMarkJwt::new, this.sign(toJwtClaimsSet(claimsSet), TrustMarkJwt.TYPE));
  }

  /**
   * Gives the expiration time from the chosen expiration.
   *
   * @param iat the issue time
   * @return the expiration time, or {@code null} for no expiration
   * @throws IllegalStateException if no expiration is chosen, or a fixed expiration time is not after the issue time
   */
  private @Nullable Instant resolveExpirationTime(final @NonNull Instant iat) {
    if (this.lifetime != null) {
      return iat.plus(this.lifetime);
    }
    if (this.expirationTime != null) {
      if (!this.expirationTime.isAfter(iat)) {
        throw new IllegalStateException("The expiration time %s of the trust mark for %s is not after its issue time"
            .formatted(this.expirationTime, this.subject));
      }
      return this.expirationTime;
    }
    if (this.noExpiration) {
      return null;
    }
    throw new IllegalStateException(
        "Choose the expiration of the trust mark with lifetime, expirationTime or noExpiration");
  }

  /**
   * Checks that the trust mark is not valid longer than its delegation.
   *
   * @param exp the expiration time of the trust mark, or {@code null}
   * @throws IllegalStateException if the delegation expires before the trust mark
   */
  private void checkDelegation(final @Nullable Instant exp) {
    final Instant delegationExp = this.delegation == null ? null : this.delegation.getExpirationTime();
    if (delegationExp == null) {
      return;
    }
    if (exp == null || exp.isAfter(delegationExp)) {
      throw new IllegalStateException("The trust mark for %s would be valid after its delegation expires at %s"
          .formatted(this.subject, delegationExp));
    }
  }

  /**
   * Clears the chosen expiration.
   */
  private void clearExpiration() {
    this.lifetime = null;
    this.expirationTime = null;
    this.noExpiration = false;
  }

}
