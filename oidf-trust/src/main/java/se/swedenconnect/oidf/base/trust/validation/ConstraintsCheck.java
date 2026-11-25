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

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Checks the {@code max_path_length} and {@code naming_constraints} constraints of the Subordinate Statements of a
 * path (OpenID Federation 1.0, Sections 6.2.1 and 6.2.2). It is shared by the trust chain builder, which uses it to
 * give up paths early, and by {@link ConstraintsValidationStep}, so that both apply the same rules.
 * <p>
 * The {@code allowed_entity_types} constraint is not checked here. It does not make a chain invalid; it removes
 * metadata of other Entity Types from the subject's metadata (Section 6.2.3), which is part of resolving metadata.
 * </p>
 *
 * @author Martin Lindström
 */
public final class ConstraintsCheck {

  private ConstraintsCheck() {
  }

  /**
   * Checks the constraints of the Subordinate Statements of a trust chain.
   *
   * @param chain the trust chain
   * @return a description of the first constraint that fails, or {@code null} if all pass
   */
  public static @Nullable String check(final @NonNull TrustChain chain) {
    if (chain.getSubordinateStatements().isEmpty()) {
      return null;
    }
    final List<EntityID> path = new ArrayList<>();
    path.add(chain.getSubject());
    path.addAll(chain.getIntermediates());
    path.add(chain.getTrustAnchor());
    final List<@Nullable TrustChainConstraints> constraints = new ArrayList<>();
    for (final SubordinateStatementJwt statement : chain.getSubordinateStatements()) {
      constraints.add(statement.getClaimsSet().getTrustChainConstraints());
    }
    return check(path, constraints);
  }

  /**
   * Checks the constraints of a path.
   * <p>
   * The path lists the entities from the subject upward. {@code constraints.get(i)} is the {@code constraints} claim
   * of the Subordinate Statement issued by {@code path.get(i + 1)} about {@code path.get(i)}, or {@code null} if it
   * has none or the statement is not known yet. A constraint of the statement issued by {@code path.get(i + 1)}
   * applies to the entities below the issuer: {@code path.get(0)} to {@code path.get(i)}, of which all but the
   * subject are Intermediates.
   * </p>
   * <p>
   * A path that is still being searched can be checked with the subject placed directly below the lowest entity
   * found so far. If that fails, no longer path through the same entities can pass.
   * </p>
   *
   * @param path the entities from the subject upward
   * @param constraints the constraints of the statements of the path, one fewer than the entities
   * @return a description of the first constraint that fails, or {@code null} if all pass
   */
  public static @Nullable String check(final @NonNull List<EntityID> path,
      final @NonNull List<@Nullable TrustChainConstraints> constraints) {
    if (constraints.size() != path.size() - 1) {
      throw new IllegalArgumentException("There must be one constraints value for each statement of the path");
    }
    for (int i = 0; i < constraints.size(); i++) {
      final TrustChainConstraints c = constraints.get(i);
      if (c == null) {
        continue;
      }
      final EntityID issuer = path.get(i + 1);
      if (c.maxPathLength() != null && i > c.maxPathLength()) {
        return "%s sets max_path_length %d, but the path has %d Intermediates below it"
            .formatted(issuer, c.maxPathLength(), i);
      }
      for (int j = 0; j <= i; j++) {
        final EntityID entity = path.get(j);
        if (c.excluded() != null && matchesAny(entity, c.excluded())) {
          return "%s is excluded by the naming_constraints of %s".formatted(entity, issuer);
        }
        if (c.permitted() != null && !matchesAny(entity, c.permitted())) {
          return "%s is not permitted by the naming_constraints of %s".formatted(entity, issuer);
        }
      }
    }
    return null;
  }

  /**
   * Tells whether the host of an entity identifier matches any of a list of naming constraints. A constraint that
   * starts with a period, such as {@code .example.com}, matches any host below that domain but not the domain itself.
   * Other constraints match that host only (RFC 5280, Section 4.2.1.10).
   *
   * @param entityId the entity identifier
   * @param names the naming constraints
   * @return whether one of the constraints matches
   */
  private static boolean matchesAny(final @NonNull EntityID entityId, final @NonNull List<String> names) {
    final String host = URI.create(entityId.getValue()).getHost();
    if (host == null) {
      return false;
    }
    final String h = host.toLowerCase(Locale.ROOT);
    for (final String name : names) {
      final String n = name.toLowerCase(Locale.ROOT);
      if (n.startsWith(".") ? h.endsWith(n) : h.equals(n)) {
        return true;
      }
    }
    return false;
  }

}
