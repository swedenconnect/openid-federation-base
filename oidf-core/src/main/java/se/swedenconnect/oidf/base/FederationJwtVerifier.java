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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory;
import com.nimbusds.jose.jwk.AsymmetricJWK;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.model.AbstractFederationJwt;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkDelegationJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;

import java.time.Instant;

/**
 * Verifies the signature and the time claims of the federation JWTs, and the trust mark rules of OpenID Federation
 * 1.0, Sections 7.2.2 and 7.3. All time checks use the clock and the clock skew of the given {@link ClockSettings}.
 *
 * @author Martin Lindström
 */
public class FederationJwtVerifier {

  /** Creates the signature verifiers. */
  private static final DefaultJWSVerifierFactory VERIFIER_FACTORY = new DefaultJWSVerifierFactory();

  /** The clock and clock skew. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param clockSettings the clock and clock skew used by the time checks, or {@code null} for
   *     {@link ClockSettings#defaults()}
   */
  public FederationJwtVerifier(final @Nullable ClockSettings clockSettings) {
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Verifies the signature of a JWT with the key identified by its {@code kid}, that it was not issued in the future
   * ({@code iat}) and that it has not expired ({@code exp}, if present).
   *
   * @param jwt the JWT
   * @param keys the keys of the issuer
   * @throws FederationValidationException if the signature or a time claim is not valid
   */
  public void verify(final @NonNull AbstractFederationJwt jwt, final @NonNull JWKSet keys)
      throws FederationValidationException {
    this.verifySignature(jwt.getSignedJWT(), keys);
    this.verifyTime(jwt.getIssueTime(), jwt.getExpirationTime());
  }

  /**
   * Verifies an Entity Configuration with the keys of its own {@code jwks} claim.
   *
   * @param entityConfiguration the Entity Configuration
   * @throws FederationValidationException if the signature or a time claim is not valid
   */
  public void verifyEntityConfiguration(final @NonNull EntityConfigurationJwt entityConfiguration)
      throws FederationValidationException {
    this.verify(entityConfiguration, entityConfiguration.getJwks());
  }

  /**
   * Verifies a trust mark (OpenID Federation 1.0, Section 7.3). The issuer must already be trusted, and its keys are
   * given here.
   * <p>
   * The {@code iss} and {@code sub} claims must be the given issuer and subject, the signature must be valid with the
   * issuer's keys, and the time claims must be valid. If the Trust Anchor lists an owner for the trust mark type
   * ({@code trust_mark_owners}), the trust mark must have a delegation, and a delegation must be valid according to
   * Section 7.2.2: issued by the owner to the issuer, for the same trust mark type, signed with the owner's keys and
   * with valid time claims.
   * </p>
   *
   * @param trustMark the trust mark
   * @param subject the entity the trust mark must apply to
   * @param issuer the trust mark issuer
   * @param issuerKeys the Federation Entity Keys of the issuer
   * @param owner the owner of the trust mark type from the Trust Anchor's {@code trust_mark_owners}, or {@code null}
   *     if the Trust Anchor lists no owner for the type
   * @throws FederationValidationException if the trust mark or its delegation is not valid
   */
  public void verifyTrustMark(final @NonNull TrustMarkJwt trustMark, final @NonNull EntityID subject,
      final @NonNull EntityID issuer, final @NonNull JWKSet issuerKeys, final @Nullable TrustMarkOwner owner)
      throws FederationValidationException {
    if (!issuer.equals(trustMark.getIssuer())) {
      throw new FederationValidationException("Trust mark iss %s is not the expected issuer %s"
          .formatted(trustMark.getIssuer(), issuer));
    }
    if (!subject.equals(trustMark.getSubject())) {
      throw new FederationValidationException("Trust mark sub %s is not the expected subject %s"
          .formatted(trustMark.getSubject(), subject));
    }
    this.verify(trustMark, issuerKeys);

    final TrustMarkDelegationJwt delegation = trustMark.getDelegation();
    if (delegation == null) {
      if (owner != null) {
        throw new FederationValidationException(
            "Trust mark of type %s has an owner but no delegation".formatted(trustMark.getTrustMarkType()));
      }
      return;
    }
    if (owner == null) {
      throw new FederationValidationException(
          "Trust mark of type %s has a delegation, but no owner is known".formatted(trustMark.getTrustMarkType()));
    }
    if (!owner.subject().equals(delegation.getIssuer())) {
      throw new FederationValidationException("Delegation iss %s is not the trust mark owner %s"
          .formatted(delegation.getIssuer(), owner.subject()));
    }
    if (!trustMark.getIssuer().equals(delegation.getSubject())) {
      throw new FederationValidationException("Delegation sub %s is not the trust mark issuer %s"
          .formatted(delegation.getSubject(), trustMark.getIssuer()));
    }
    if (!trustMark.getTrustMarkType().equals(delegation.getTrustMarkType())) {
      throw new FederationValidationException("Delegation trust_mark_type %s is not the trust mark's %s"
          .formatted(delegation.getTrustMarkType(), trustMark.getTrustMarkType()));
    }
    this.verify(delegation, owner.jwks());
  }

  /**
   * Verifies the signature of a JWT with the key identified by its {@code kid}.
   *
   * @param jwt the JWT
   * @param keys the keys
   * @throws FederationValidationException if no key matches or the signature is not valid
   */
  private void verifySignature(final @NonNull SignedJWT jwt, final @NonNull JWKSet keys)
      throws FederationValidationException {
    final String kid = jwt.getHeader().getKeyID();
    final JWK key = keys.getKeyByKeyId(kid);
    if (key == null) {
      throw new FederationValidationException("No key with kid %s".formatted(kid));
    }
    if (!(key instanceof final AsymmetricJWK asymmetricKey)) {
      throw new FederationValidationException("The key with kid %s is not an asymmetric key".formatted(kid));
    }
    try {
      final JWSVerifier verifier = VERIFIER_FACTORY.createJWSVerifier(jwt.getHeader(), asymmetricKey.toPublicKey());
      if (!jwt.verify(verifier)) {
        throw new FederationValidationException("Invalid signature (kid %s)".formatted(kid));
      }
    }
    catch (final JOSEException e) {
      throw new FederationValidationException(
          "The signature cannot be verified with the key with kid %s: %s".formatted(kid, e.getMessage()), e);
    }
  }

  /**
   * Verifies the time claims.
   *
   * @param issueTime the {@code iat} claim
   * @param expirationTime the {@code exp} claim, or {@code null}
   * @throws FederationValidationException if the JWT was issued in the future or has expired
   */
  private void verifyTime(final @NonNull Instant issueTime, final @Nullable Instant expirationTime)
      throws FederationValidationException {
    if (this.clockSettings.isInFuture(issueTime)) {
      throw new FederationValidationException("Issued in the future (iat %s)".formatted(issueTime));
    }
    if (expirationTime != null && this.clockSettings.isExpired(expirationTime)) {
      throw new FederationValidationException("Expired (exp %s)".formatted(expirationTime));
    }
  }

}
