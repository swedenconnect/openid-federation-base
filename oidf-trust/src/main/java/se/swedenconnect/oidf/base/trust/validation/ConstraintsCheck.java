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
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.RegistrationPolicyRule;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.trust.TrustChain;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Checks the {@code max_path_length} and {@code naming_constraints} constraints of the Subordinate Statements of a
 * path (OpenID Federation 1.0, Sections 6.2.1 and 6.2.2), and the {@code registration_policy} constraint of OpenID
 * Federation Registration Policy 1.0, Section 3. It is shared by the trust chain builder, which uses it to give up
 * paths early, by {@link ConstraintsValidationStep} and by the metadata resolution, so that all apply the same rules.
 * <p>
 * The {@code allowed_entity_types} constraint is not checked here. It does not make a chain invalid; it removes
 * metadata of other Entity Types from the subject's metadata (Section 6.2.3), which is part of resolving metadata.
 * </p>
 * <p>
 * A {@code registration_policy} rule applies to the Subordinate Statement that holds the constraint and to all
 * Subordinate Statements below it. The subject of a statement has the Entity Type {@code federation_entity} when it
 * is an Intermediate, and the Entity Types of the metadata of its Entity Configuration when it is the subject of the
 * chain.
 * </p>
 *
 * @author Martin Lindström
 */
public final class ConstraintsCheck {

  /** The Entity Type of an Intermediate, for the {@code registration_policy} rules. */
  private static final Set<String> INTERMEDIATE_TYPES = Set.of(EntityType.FEDERATION_ENTITY.getValue());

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
    return check(path, new ArrayList<>(chain.getSubordinateStatements()),
        entityTypes(chain.getSubjectConfiguration()));
  }

  /**
   * Checks the constraints of a path.
   * <p>
   * The path lists the entities from the subject upward. {@code statements.get(i)} is the Subordinate Statement issued
   * by {@code path.get(i + 1)} about {@code path.get(i)}, or {@code null} if it is not known yet. A constraint of the
   * statement issued by {@code path.get(i + 1)} applies to the entities below the issuer: {@code path.get(0)} to
   * {@code path.get(i)}, of which all but the subject are Intermediates, and to the statements about them.
   * </p>
   * <p>
   * A path that is still being searched can be checked with the subject placed directly below the lowest entity
   * found so far, and no statement about it. If that fails, no longer path through the same entities can pass. When
   * the subject's Entity Types are not known yet, the statement about the subject is not checked against the
   * {@code registration_policy} rules.
   * </p>
   *
   * @param path the entities from the subject upward
   * @param statements the Subordinate Statements of the path, one fewer than the entities, {@code null} for a
   *     statement that is not known yet
   * @param subjectEntityTypes the Entity Types of the subject, from its Entity Configuration, or {@code null} if they
   *     are not known yet
   * @return a description of the first constraint that fails, or {@code null} if all pass
   */
  public static @Nullable String check(final @NonNull List<EntityID> path,
      final @NonNull List<@Nullable SubordinateStatementJwt> statements,
      final @Nullable Collection<String> subjectEntityTypes) {
    if (statements.size() != path.size() - 1) {
      throw new IllegalArgumentException("There must be one statement for each step of the path");
    }
    for (int i = 0; i < statements.size(); i++) {
      final SubordinateStatementJwt statement = statements.get(i);
      final TrustChainConstraints c = statement != null ? statement.getClaimsSet().getTrustChainConstraints() : null;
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
      if (c.registrationPolicy() != null) {
        final String broken = checkRegistrationPolicy(path, statements, subjectEntityTypes, i, c.registrationPolicy());
        if (broken != null) {
          return broken;
        }
      }
    }
    return null;
  }

  /**
   * Checks the {@code registration_policy} rules of a statement against that statement and the statements below it.
   *
   * @param path the entities from the subject upward
   * @param statements the Subordinate Statements of the path
   * @param subjectEntityTypes the Entity Types of the subject, or {@code null} if not known yet
   * @param holder the index of the statement that holds the rules
   * @param rules the rules
   * @return a description of the first rule that fails, or {@code null} if all pass
   */
  private static @Nullable String checkRegistrationPolicy(final @NonNull List<EntityID> path,
      final @NonNull List<@Nullable SubordinateStatementJwt> statements,
      final @Nullable Collection<String> subjectEntityTypes, final int holder,
      final @NonNull List<RegistrationPolicyRule> rules) {
    for (int j = 0; j <= holder; j++) {
      final SubordinateStatementJwt statement = statements.get(j);
      final Collection<String> types = j == 0 ? subjectEntityTypes : INTERMEDIATE_TYPES;
      if (statement == null || types == null) {
        continue;
      }
      final List<URI> registrationPolicy = statement.getClaimsSet().getRegistrationPolicy();
      for (final RegistrationPolicyRule rule : rules) {
        if (rule.appliesTo(types) && !rule.isSatisfiedBy(registrationPolicy)) {
          return "The statement from %s about %s does not have any of the registration policies %s, required by "
              .formatted(path.get(j + 1), path.get(j), rule.policy())
              + "the registration_policy constraint of %s".formatted(path.get(holder + 1));
        }
      }
    }
    return null;
  }

  /**
   * Gets the Entity Types of an entity: the types of the metadata of its Entity Configuration.
   *
   * @param entityConfiguration the Entity Configuration
   * @return the Entity Types
   */
  private static @NonNull Set<String> entityTypes(final @NonNull EntityConfigurationJwt entityConfiguration) {
    final Map<String, Map<String, Object>> metadata = entityConfiguration.getClaimsSet().getMetadata();
    return metadata == null ? Set.of() : Set.copyOf(metadata.keySet());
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
