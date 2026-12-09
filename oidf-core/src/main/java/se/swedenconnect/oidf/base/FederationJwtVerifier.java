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
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.model.AbstractFederationJwt;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;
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

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(FederationJwtVerifier.class);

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
   * ({@code iat}, if present) and that it has not expired ({@code exp}, if present).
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
   * Verifies a signed JWK Set (OpenID Federation 1.0, Section 5.2.1) with the Federation Entity Keys of the entity
   * that owns the keys, taken from its Entity Configuration, which the caller has validated through a trust chain.
   * <p>
   * The {@code sub} claim must be the entity, the signature must be valid with the entity's keys, the time claims
   * that are present must be valid, and the keys must follow the {@code use} rule, see {@link #checkKeyUse(JWKSet)}.
   * The specification says that {@code iss} SHOULD be the same as {@code sub}; another issuer is accepted, since the
   * set is signed with the entity's own keys, and is logged.
   * </p>
   *
   * @param signedJwks the signed JWK Set
   * @param entityId the entity that owns the keys
   * @param entityKeys the Federation Entity Keys of the entity
   * @throws FederationValidationException if the signed JWK Set is not valid
   */
  public void verifySignedJwks(final @NonNull SignedJwksJwt signedJwks, final @NonNull EntityID entityId,
      final @NonNull JWKSet entityKeys) throws FederationValidationException {
    if (!entityId.equals(signedJwks.getSubject())) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWKS,
          "Signed JWK Set sub %s is not the expected entity %s"
          .formatted(signedJwks.getSubject(), entityId));
    }
    this.verify(signedJwks, entityKeys);
    checkKeyUse(signedJwks.getKeys());
    if (!entityId.equals(signedJwks.getIssuer())) {
      log.info("The signed JWK Set of {} is issued by {}, which is accepted since it is signed with the keys of {}",
          entityId, signedJwks.getIssuer(), entityId);
    }
  }

  /**
   * Checks the {@code use} rule of OpenID Federation 1.0, Section 5.2.1, for the keys of an Entity Type: when both
   * signing and encryption keys are present, every key must have a {@code use} parameter. A key's purpose can only be
   * known from its {@code use}, so the rule is broken when a key is marked for encryption and another key has no
   * {@code use}.
   *
   * @param keys the keys
   * @throws FederationValidationException if the rule is broken
   */
  public static void checkKeyUse(final @NonNull JWKSet keys) throws FederationValidationException {
    final boolean encryption = keys.getKeys().stream().anyMatch(k -> KeyUse.ENCRYPTION.equals(k.getKeyUse()));
    if (encryption && keys.getKeys().stream().anyMatch(k -> k.getKeyUse() == null)) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWKS,
          "The JWK Set has encryption keys and keys without use; every key must then have use");
    }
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
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "Trust mark iss %s is not the expected issuer %s"
          .formatted(trustMark.getIssuer(), issuer));
    }
    if (!subject.equals(trustMark.getSubject())) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "Trust mark sub %s is not the expected subject %s"
          .formatted(trustMark.getSubject(), subject));
    }
    this.verify(trustMark, issuerKeys);

    final TrustMarkDelegationJwt delegation = trustMark.getDelegation();
    if (delegation == null) {
      if (owner != null) {
        throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
            "Trust mark of type %s has an owner but no delegation".formatted(trustMark.getTrustMarkType()));
      }
      return;
    }
    if (owner == null) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "Trust mark of type %s has a delegation, but no owner is known".formatted(trustMark.getTrustMarkType()));
    }
    if (!owner.subject().equals(delegation.getIssuer())) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "Delegation iss %s is not the trust mark owner %s"
          .formatted(delegation.getIssuer(), owner.subject()));
    }
    if (!trustMark.getIssuer().equals(delegation.getSubject())) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "Delegation sub %s is not the trust mark issuer %s"
          .formatted(delegation.getSubject(), trustMark.getIssuer()));
    }
    if (!trustMark.getTrustMarkType().equals(delegation.getTrustMarkType())) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "Delegation trust_mark_type %s is not the trust mark's %s"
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
      throw new FederationValidationException(ErrorCodes.INVALID_SIGNATURE, "No key with kid %s".formatted(kid));
    }
    if (!(key instanceof final AsymmetricJWK asymmetricKey)) {
      throw new FederationValidationException(ErrorCodes.INVALID_SIGNATURE,
          "The key with kid %s is not an asymmetric key".formatted(kid));
    }
    try {
      final JWSVerifier verifier = VERIFIER_FACTORY.createJWSVerifier(jwt.getHeader(), asymmetricKey.toPublicKey());
      if (!jwt.verify(verifier)) {
        throw new FederationValidationException(ErrorCodes.INVALID_SIGNATURE,
            "Invalid signature (kid %s)".formatted(kid));
      }
    }
    catch (final JOSEException e) {
      throw new FederationValidationException(ErrorCodes.INVALID_SIGNATURE,
          "The signature cannot be verified with the key with kid %s: %s".formatted(kid, e.getMessage()), e);
    }
  }

  /**
   * Verifies the time claims.
   *
   * @param issueTime the {@code iat} claim, or {@code null}
   * @param expirationTime the {@code exp} claim, or {@code null}
   * @throws FederationValidationException if the JWT was issued in the future or has expired
   */
  private void verifyTime(final @Nullable Instant issueTime, final @Nullable Instant expirationTime)
      throws FederationValidationException {
    if (issueTime != null && this.clockSettings.isInFuture(issueTime)) {
      throw new FederationValidationException(ErrorCodes.INVALID_TIME,
          "Issued in the future (iat %s)".formatted(issueTime));
    }
    if (expirationTime != null && this.clockSettings.isExpired(expirationTime)) {
      throw new FederationValidationException(ErrorCodes.INVALID_TIME, "Expired (exp %s)".formatted(expirationTime));
    }
  }

}
