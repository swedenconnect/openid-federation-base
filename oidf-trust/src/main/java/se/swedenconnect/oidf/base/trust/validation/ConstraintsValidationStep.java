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
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;

/**
 * Checks the {@code max_path_length}, {@code naming_constraints} and {@code registration_policy} constraints of the
 * Subordinate Statements of a trust chain (OpenID Federation 1.0, Section 6.2, and OpenID Federation Registration
 * Policy 1.0, Section 3), see {@link ConstraintsCheck}. The {@code allowed_entity_types} constraint is applied when the
 * metadata is resolved (Section 6.2.3).
 * <p>
 * The constraints are applied when a chain is resolved, so this step is not among the default steps of
 * {@link TrustChainValidator}. It is for a caller that validates a chain without resolving it, for example a chain
 * received from a resolver, and wants the constraints checked.
 * </p>
 *
 * @author Martin Lindström
 */
public class ConstraintsValidationStep implements TrustChainValidationStep {

  /** {@inheritDoc} */
  @Override
  public void validate(final @NonNull TrustChain chain, final @NonNull TrustChainValidationContext context)
      throws TrustChainValidationException {
    final String broken = ConstraintsCheck.check(chain);
    if (broken != null) {
      throw new TrustChainValidationException(TrustErrorCodes.INVALID_TRUST_CHAIN,
          "Constraint not satisfied: " + broken);
    }
  }

}
