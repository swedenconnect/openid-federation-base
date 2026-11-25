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

import java.util.Set;

/**
 * One step of the validation of a trust chain by {@link TrustChainValidator}. A federation profile can add steps of
 * its own for rules of its own.
 *
 * @author Martin Lindström
 */
public interface TrustChainValidationStep {

  /**
   * Validates a trust chain.
   *
   * @param chain the trust chain, whose structure is already checked by {@link TrustChain}
   * @param context the context of the validation
   * @throws TrustChainValidationException if the chain is not valid
   */
  void validate(final @NonNull TrustChain chain, final @NonNull TrustChainValidationContext context)
      throws TrustChainValidationException;

  /**
   * Gets the names of the extension claims that this step processes. They may then be listed in {@code crit}
   * (OpenID Federation 1.0, Section 13.4), since the claims are understood and processed.
   *
   * @return the claim names, empty by default
   */
  default @NonNull Set<String> understoodClaims() {
    return Set.of();
  }

}
