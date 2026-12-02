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

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.HistoricalKeysJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

/**
 * The checks that a response fetched through an Entity Configuration comes from that entity, shared by the default
 * methods of {@link FederationClient} and by {@link AbstractFederationClient}.
 *
 * @author Martin Lindström
 */
final class FederationClientChecks {

  /** Hidden constructor. */
  private FederationClientChecks() {
  }

  /**
   * Checks that a Subordinate Statement is issued by the superior.
   *
   * @param superior the Entity Configuration of the superior
   * @param statement the Subordinate Statement
   * @return the Subordinate Statement
   * @throws FederationFetchException if it is issued by another entity
   */
  static @NonNull SubordinateStatementJwt checkSubordinateIssuer(final @NonNull EntityConfigurationJwt superior,
      final @NonNull SubordinateStatementJwt statement) throws FederationFetchException {
    if (!superior.getSubject().equals(statement.getIssuer())) {
      throw new FederationFetchException(FetchError.invalidResponse(
          "Expected a Subordinate Statement from %s but got one from %s"
              .formatted(superior.getSubject(), statement.getIssuer())));
    }
    return statement;
  }

  /**
   * Checks that a trust mark is issued by the issuer.
   *
   * @param issuer the Entity Configuration of the issuer
   * @param trustMark the trust mark
   * @return the trust mark
   * @throws FederationFetchException if it is issued by another entity
   */
  static @NonNull TrustMarkJwt checkTrustMarkIssuer(final @NonNull EntityConfigurationJwt issuer,
      final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
    if (!issuer.getSubject().equals(trustMark.getIssuer())) {
      throw new FederationFetchException(FetchError.invalidResponse(
          "Expected a trust mark from %s but got one from %s".formatted(issuer.getSubject(), trustMark.getIssuer())));
    }
    return trustMark;
  }

  /**
   * Checks that an Entity Configuration is that of the issuer of a trust mark, before its status is asked for.
   *
   * @param issuer the Entity Configuration
   * @param trustMark the trust mark
   * @throws IllegalArgumentException if the Entity Configuration is not that of the issuer of the trust mark
   */
  static void checkStatusIssuer(final @NonNull EntityConfigurationJwt issuer, final @NonNull TrustMarkJwt trustMark) {
    if (!issuer.getSubject().equals(trustMark.getIssuer())) {
      throw new IllegalArgumentException("The Entity Configuration of %s is not that of the trust mark issuer %s"
          .formatted(issuer.getSubject(), trustMark.getIssuer()));
    }
  }

  /**
   * Checks that a historical keys response is issued by the entity.
   *
   * @param entityConfiguration the Entity Configuration of the entity
   * @param historicalKeys the historical keys response
   * @return the historical keys response
   * @throws FederationFetchException if it is issued by another entity
   */
  static @NonNull HistoricalKeysJwt checkHistoricalKeysIssuer(final @NonNull EntityConfigurationJwt entityConfiguration,
      final @NonNull HistoricalKeysJwt historicalKeys) throws FederationFetchException {
    if (!entityConfiguration.getSubject().equals(historicalKeys.getIssuer())) {
      throw new FederationFetchException(FetchError.invalidResponse("Expected the historical keys of %s but got %s"
          .formatted(entityConfiguration.getSubject(), historicalKeys.getIssuer())));
    }
    return historicalKeys;
  }

}
