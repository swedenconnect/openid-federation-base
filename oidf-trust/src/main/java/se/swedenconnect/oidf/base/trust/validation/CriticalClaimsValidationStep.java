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
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.trust.TrustChain;

import java.util.List;

/**
 * Checks that every claim listed in the {@code crit} claim of a statement of a trust chain is understood (OpenID
 * Federation 1.0, Section 13.4). The understood claims are the extension claims processed by the library and those
 * declared by the steps of the validator ({@link TrustChainValidationStep#understoodClaims()}).
 *
 * @author Martin Lindström
 */
public class CriticalClaimsValidationStep implements TrustChainValidationStep {

  /** {@inheritDoc} */
  @Override
  public void validate(final @NonNull TrustChain chain, final @NonNull TrustChainValidationContext context)
      throws TrustChainValidationException {
    for (final EntityStatementJwt statement : chain.getStatements()) {
      final List<String> crit = statement.getClaimsSet().getCriticalExtensionClaims();
      if (crit == null) {
        continue;
      }
      for (final String name : crit) {
        if (!context.getUnderstoodClaims().contains(name)) {
          throw StatementSyntaxValidationStep.invalid(ErrorCodes.INVALID_JWT, statement,
              "crit lists %s, which is not understood".formatted(name));
        }
      }
    }
  }

}
