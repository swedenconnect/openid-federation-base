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
package se.swedenconnect.oidf.base.trust.validation;

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationJwtVerifier;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.LibraryVersion;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.trust.TrustChain;

import java.io.Serial;
import java.util.List;

/**
 * Checks the time claims and the signatures of the statements of a trust chain (OpenID Federation 1.0, Section
 * 10.2). The time claims of all statements are checked first, since that is cheap. Then the signatures:
 * <ul>
 * <li>the subject's Entity Configuration with the keys of its own {@code jwks} claim,</li>
 * <li>the last Entity Configuration with the configured keys of the trusted entity, and also with the keys of its own
 * {@code jwks} claim, so that a trusted entity that does not publish the key it signs with is rejected,</li>
 * <li>each statement with the keys of the {@code jwks} claim of the statement after it, which is a statement about
 * the issuer.</li>
 * </ul>
 *
 * @author Martin Lindström
 */
public class SignatureValidationStep implements TrustChainValidationStep {

  /** {@inheritDoc} */
  @Override
  public void validate(final @NonNull TrustChain chain, final @NonNull TrustChainValidationContext context)
      throws TrustChainValidationException {
    final List<EntityStatementJwt> statements = chain.getStatements();
    final ClockSettings clock = context.getClockSettings();
    for (final EntityStatementJwt statement : statements) {
      if (clock.isInFuture(statement.getIssueTime())) {
        throw new StatementTimeException(StatementSyntaxValidationStep.invalid(ErrorCodes.INVALID_TIME, statement,
            "issued in the future (iat %s)".formatted(statement.getIssueTime())).getMessage());
      }
      if (clock.isExpired(statement.getExpirationTime())) {
        throw new StatementTimeException(StatementSyntaxValidationStep.invalid(ErrorCodes.INVALID_TIME, statement,
            "expired (exp %s)".formatted(statement.getExpirationTime())).getMessage());
      }
    }

    final FederationJwtVerifier verifier = new FederationJwtVerifier(clock);
    final EntityStatementJwt subjectConfiguration = statements.getFirst();
    verify(verifier, subjectConfiguration, subjectConfiguration, "its own jwks");
    final EntityStatementJwt trustedConfiguration = statements.getLast();
    try {
      verifier.verify(trustedConfiguration, context.getTrustedEntity().getKeys());
    }
    catch (final FederationValidationException e) {
      throw StatementSyntaxValidationStep.invalid(e.getErrorCode(), trustedConfiguration,
          "not valid with the configured keys of the trusted entity: " + e.getMessage());
    }
    if (statements.size() > 1) {
      verify(verifier, trustedConfiguration, trustedConfiguration, "its own jwks");
    }
    for (int i = 0; i < statements.size() - 1; i++) {
      verify(verifier, statements.get(i), statements.get(i + 1), "the jwks of the statement about its issuer");
    }
  }

  /**
   * Verifies a statement with the {@code jwks} claim of another.
   *
   * @param verifier the verifier
   * @param statement the statement
   * @param keysFrom the statement whose {@code jwks} holds the keys
   * @param description where the keys come from, for the message
   * @throws TrustChainValidationException if the signature is not valid
   */
  private static void verify(final @NonNull FederationJwtVerifier verifier, final @NonNull EntityStatementJwt statement,
      final @NonNull EntityStatementJwt keysFrom, final @NonNull String description)
      throws TrustChainValidationException {
    try {
      verifier.verify(statement, keysFrom.getJwks());
    }
    catch (final FederationValidationException e) {
      throw StatementSyntaxValidationStep.invalid(e.getErrorCode(), statement,
          "not valid with %s: %s".formatted(description, e.getMessage()));
    }
  }

  /**
   * A statement that is issued in the future or has expired, so that a rejection can tell it from a signature that
   * fails.
   */
  static final class StatementTimeException extends TrustChainValidationException {

    /** For serialization. */
    @Serial
    private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

    /**
     * Constructor.
     *
     * @param message the message
     */
    StatementTimeException(final @NonNull String message) {
      super(ErrorCodes.INVALID_TIME, message);
    }
  }

}
