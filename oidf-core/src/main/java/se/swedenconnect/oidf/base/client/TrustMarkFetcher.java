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
package se.swedenconnect.oidf.base.client;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.util.Objects;

/**
 * Fetches a trust mark for an entity from the trust mark endpoint of its issuer, and checks it, for example before it
 * is added to the entity's Entity Configuration.
 * <p>
 * The issuer's Entity Configuration is fetched and checked with its own keys, and the trust mark endpoint is read from
 * it. The trust mark must have the requested issuer, subject and trust mark type, a valid signature with the issuer's
 * keys, and valid time claims. The issuer is not validated through a trust chain, and a {@code delegation} in the trust
 * mark is not checked, since the trust mark owner is known only by the Trust Anchor. Those checks are made by the
 * entities that read the trust mark. The purpose here is to not publish a trust mark that is wrong or broken.
 * </p>
 * <p>
 * The fetches go through the given {@link FederationClient}, so its caching applies.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustMarkFetcher {

  /** The federation client. */
  private final FederationClient client;

  /** Checks the signatures and time claims. */
  private final FederationJwtVerifier verifier;

  /**
   * Constructor.
   *
   * @param client the federation client
   * @param clockSettings the clock and clock skew used by the time checks, or {@code null} for
   *     {@link ClockSettings#defaults()}
   */
  public TrustMarkFetcher(final @NonNull FederationClient client, final @Nullable ClockSettings clockSettings) {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.verifier = new FederationJwtVerifier(clockSettings);
  }

  /**
   * Fetches and checks a trust mark.
   *
   * @param issuer the trust mark issuer
   * @param trustMarkType the trust mark type
   * @param subject the entity the trust mark is issued to
   * @return the trust mark
   * @throws FederationFetchException if the issuer's Entity Configuration or the trust mark cannot be obtained
   * @throws FederationValidationException if the issuer's Entity Configuration or the trust mark is not valid
   */
  public @NonNull TrustMarkJwt fetch(final @NonNull EntityID issuer, final @NonNull String trustMarkType,
      final @NonNull EntityID subject) throws FederationFetchException, FederationValidationException {
    Objects.requireNonNull(issuer, "issuer must not be null");
    Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
    Objects.requireNonNull(subject, "subject must not be null");

    final EntityConfigurationJwt issuerConfiguration = this.client.entityConfiguration(issuer);
    try {
      this.verifier.verifyEntityConfiguration(issuerConfiguration);
    }
    catch (final FederationValidationException e) {
      throw new FederationValidationException(e.getErrorCode(),
          "Entity Configuration of trust mark issuer %s is not valid: %s"
          .formatted(issuer, e.getMessage()), e);
    }

    final TrustMarkJwt trustMark = this.client.trustMark(issuerConfiguration, trustMarkType, subject);
    if (!trustMarkType.equals(trustMark.getTrustMarkType())) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "Trust mark from %s has trust_mark_type %s, expected %s"
          .formatted(issuer, trustMark.getTrustMarkType(), trustMarkType));
    }
    if (!issuer.equals(trustMark.getIssuer())) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK, "Trust mark of type %s from %s has iss %s"
          .formatted(trustMarkType, issuer, trustMark.getIssuer()));
    }
    if (!subject.equals(trustMark.getSubject())) {
      throw new FederationValidationException(ErrorCodes.INVALID_TRUST_MARK,
          "Trust mark of type %s from %s has sub %s, expected %s"
          .formatted(trustMarkType, issuer, trustMark.getSubject(), subject));
    }
    try {
      this.verifier.verify(trustMark, issuerConfiguration.getJwks());
    }
    catch (final FederationValidationException e) {
      throw new FederationValidationException(e.getErrorCode(), "Trust mark of type %s from %s is not valid: %s"
          .formatted(trustMarkType, issuer, e.getMessage()), e);
    }
    return trustMark;
  }

}
