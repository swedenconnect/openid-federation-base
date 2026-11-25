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
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.trust.TrustChain;

import java.util.ArrayList;
import java.util.List;

/**
 * Checks the {@code max_path_length} and {@code naming_constraints} constraints of the Subordinate Statements of a
 * trust chain (OpenID Federation 1.0, Section 6.2). The {@code allowed_entity_types} constraint does not make a chain
 * invalid; it is applied when the metadata is resolved (Section 6.2.3).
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
    if (chain.getSubordinateStatements().isEmpty()) {
      return;
    }
    final List<EntityID> path = new ArrayList<>();
    path.add(chain.getSubject());
    path.addAll(chain.getIntermediates());
    path.add(chain.getTrustAnchor());
    final List<@Nullable TrustChainConstraints> constraints = new ArrayList<>();
    for (final SubordinateStatementJwt statement : chain.getSubordinateStatements()) {
      constraints.add(statement.getClaimsSet().getTrustChainConstraints());
    }
    final String broken = ConstraintsCheck.check(path, constraints);
    if (broken != null) {
      throw new TrustChainValidationException("Constraint not satisfied: " + broken);
    }
  }

}
