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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.EntityStatementClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.SubordinateStatementClaimsSet;
import se.swedenconnect.oidf.base.trust.TrustChain;

import java.util.HashSet;
import java.util.List;
import java.util.Map;

/**
 * Checks the rules for the claims of the statements of a trust chain that parsing does not check. Parsing a statement
 * already checks the required claims, the types of the claims, that an Entity Configuration has no claims of a
 * Subordinate Statement and the other way around, and the entity identifiers. This step checks:
 * <ul>
 * <li>{@code crit} (OpenID Federation 1.0, Section 13.4): not empty, no duplicates, no claims defined by the
 * specification, and only claims present in the statement.</li>
 * <li>{@code authority_hints} and {@code trust_anchor_hints} of Entity Configurations, and
 * {@code metadata_policy_crit} of Subordinate Statements: not empty (Sections 3.1.2 and 3.1.3).</li>
 * </ul>
 *
 * @author Martin Lindström
 */
public class StatementSyntaxValidationStep implements TrustChainValidationStep {

  /** {@inheritDoc} */
  @Override
  public void validate(final @NonNull TrustChain chain, final @NonNull TrustChainValidationContext context)
      throws TrustChainValidationException {
    for (final EntityStatementJwt statement : chain.getStatements()) {
      final Map<String, Object> claims = statement.getClaimsSet().toJSONObject();
      checkCrit(statement, claims);
      if (statement instanceof EntityConfigurationJwt) {
        checkNotEmpty(statement, claims, "authority_hints");
        checkNotEmpty(statement, claims, "trust_anchor_hints");
      }
      else if (statement instanceof SubordinateStatementJwt) {
        checkNotEmpty(statement, claims, SubordinateStatementClaimsSet.METADATA_POLICY_CRIT_CLAIM_NAME);
      }
    }
  }

  /**
   * Checks the {@code crit} claim.
   *
   * @param statement the statement
   * @param claims the claims of the statement
   * @throws TrustChainValidationException if the claim breaks a rule of Section 13.4
   */
  private static void checkCrit(final @NonNull EntityStatementJwt statement, final @NonNull Map<String, Object> claims)
      throws TrustChainValidationException {
    final List<String> crit = statement.getClaimsSet().getCriticalExtensionClaims();
    if (crit == null) {
      return;
    }
    if (crit.isEmpty()) {
      throw invalid(ErrorCodes.INVALID_JWT, statement, "crit must not be empty");
    }
    if (new HashSet<>(crit).size() != crit.size()) {
      throw invalid(ErrorCodes.INVALID_JWT, statement, "crit lists a claim twice: " + crit);
    }
    for (final String name : crit) {
      if (EntityStatementClaimsSet.getStandardClaimNames().contains(name)) {
        throw invalid(ErrorCodes.INVALID_JWT, statement,
            "crit lists %s, which is defined by the specification".formatted(name));
      }
      if (!claims.containsKey(name)) {
        throw invalid(ErrorCodes.INVALID_JWT, statement,
            "crit lists %s, which is not a claim of the statement".formatted(name));
      }
    }
  }

  /**
   * Checks that a claim, if present, is not an empty array.
   *
   * @param statement the statement
   * @param claims the claims of the statement
   * @param name the claim name
   * @throws TrustChainValidationException if the claim is an empty array
   */
  private static void checkNotEmpty(final @NonNull EntityStatementJwt statement,
      final @NonNull Map<String, Object> claims, final @NonNull String name) throws TrustChainValidationException {
    if (claims.get(name) instanceof final List<?> list && list.isEmpty()) {
      throw invalid(ErrorCodes.INVALID_JWT, statement, "%s must not be empty".formatted(name));
    }
  }

  /**
   * Creates the exception for a statement that breaks a rule.
   *
   * @param errorCode the error code
   * @param statement the statement
   * @param problem the problem
   * @return the exception
   */
  static @NonNull TrustChainValidationException invalid(final @NonNull String errorCode,
      final @NonNull EntityStatementJwt statement, final @NonNull String problem) {
    final EntityID issuer = statement.getIssuer();
    final EntityID subject = statement.getSubject();
    return new TrustChainValidationException(errorCode, issuer.equals(subject)
        ? "Entity Configuration of %s: %s".formatted(issuer, problem)
        : "Subordinate Statement from %s about %s: %s".formatted(issuer, subject, problem));
  }

}
