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
package se.swedenconnect.oidf.base.trust.resolution;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.nimbus.policy.MetadataPolicy;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.validation.ConstraintsCheck;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Resolves the metadata of the subject of a trust chain (OpenID Federation 1.0, Sections 6.1.4 and 6.2). The chain
 * must already be validated, see {@link se.swedenconnect.oidf.base.trust.validation.TrustChainValidator}.
 * <p>
 * The steps are:
 * </p>
 * <ol>
 * <li>The {@code max_path_length} and {@code naming_constraints} constraints of the Subordinate Statements are
 * checked (Section 6.2).</li>
 * <li>The metadata of the subject's Entity Configuration is taken, and the {@code metadata} claim of the Subordinate
 * Statement about the subject is applied to it: its parameters override those of the subject, for the Entity Types
 * that the subject has (Section 3.1.1).</li>
 * <li>The Entity Types that an {@code allowed_entity_types} constraint does not allow are removed, except
 * {@code federation_entity} (Section 6.2.3). If that leaves no metadata at all, the chain is not valid. Only
 * {@code federation_entity} metadata left is a valid result.</li>
 * <li>The metadata policies of the Subordinate Statements are combined per Entity Type, from the one issued by the
 * Trust Anchor down to the one about the subject. The operators listed in the {@code metadata_policy_crit} claim of
 * any of the statements are critical for all of them (Section 6.1.4.1).</li>
 * <li>The combined policy is applied to the metadata of each Entity Type (Section 6.1.4.2).</li>
 * </ol>
 * <p>
 * The policy operators are those of {@code nimbus-oidf-addons} ({@link MetadataPolicy}).
 * </p>
 *
 * @author Martin Lindström
 */
public class MetadataResolver {

  /** Class logger. */
  private static final Logger log = LoggerFactory.getLogger(MetadataResolver.class);

  /** The federation entity Entity Type, which is never removed. */
  private static final String FEDERATION_ENTITY = EntityType.FEDERATION_ENTITY.getValue();

  /**
   * Resolves the metadata of the subject of a validated trust chain.
   *
   * @param chain the validated trust chain
   * @return the resolved metadata
   * @throws MetadataResolutionException if a constraint is not satisfied, a policy cannot be parsed or combined, or
   *     the metadata does not comply with the policy
   */
  public @NonNull ResolvedMetadata resolve(final @NonNull TrustChain chain) throws MetadataResolutionException {
    final String broken = ConstraintsCheck.check(chain);
    if (broken != null) {
      throw new MetadataResolutionException("Constraint not satisfied for %s: %s".formatted(chain, broken));
    }
    final Map<String, Map<String, Object>> metadata = this.subjectMetadata(chain);
    this.removeDisallowedEntityTypes(chain, metadata);

    final Map<String, MetadataPolicy> policies = this.combinedPolicies(chain);
    for (final Map.Entry<String, Map<String, Object>> entry : metadata.entrySet()) {
      final MetadataPolicy policy = policies.get(entry.getKey());
      if (policy != null) {
        try {
          entry.setValue(policy.apply(entry.getValue()));
        }
        catch (final PolicyViolationException e) {
          throw new MetadataResolutionException("The %s metadata of %s does not comply with the metadata policy: %s"
              .formatted(entry.getKey(), chain.getSubject(), e.getMessage()), e);
        }
      }
    }
    log.debug("Resolved the metadata of '{}' for the Entity Types {} through {}", chain.getSubject(),
        metadata.keySet(), chain);
    log.trace("The resolved metadata of '{}': {}", chain.getSubject(), metadata);
    return new ResolvedMetadata(metadata);
  }

  /**
   * Gets the metadata of the subject's Entity Configuration, with the {@code metadata} of the Subordinate Statement
   * about the subject applied.
   *
   * @param chain the trust chain
   * @return the metadata by Entity Type Identifier, a modifiable copy
   */
  private @NonNull Map<String, Map<String, Object>> subjectMetadata(final @NonNull TrustChain chain) {
    final Map<String, Map<String, Object>> metadata = new LinkedHashMap<>();
    final Map<String, Map<String, Object>> own = chain.getSubjectConfiguration().getClaimsSet().getMetadata();
    if (own != null) {
      own.forEach((type, parameters) -> metadata.put(type, new LinkedHashMap<>(parameters)));
    }
    if (!chain.getSubordinateStatements().isEmpty()) {
      final Map<String, Map<String, Object>> fromSuperior =
          chain.getSubordinateStatements().getFirst().getClaimsSet().getMetadata();
      if (fromSuperior != null) {
        fromSuperior.forEach((type, parameters) -> {
          final Map<String, Object> target = metadata.get(type);
          if (target != null) {
            log.debug("The {} metadata of '{}' gets the parameters {} from the Subordinate Statement of {}", type,
                chain.getSubject(), parameters.keySet(), chain.getSubordinateStatements().getFirst().getIssuer());
            target.putAll(parameters);
          }
        });
      }
    }
    return metadata;
  }

  /**
   * Removes the Entity Types that an {@code allowed_entity_types} constraint does not allow.
   *
   * @param chain the trust chain
   * @param metadata the metadata, which is changed
   * @throws MetadataResolutionException if no metadata is left after Entity Types were removed
   */
  private void removeDisallowedEntityTypes(final @NonNull TrustChain chain,
      final @NonNull Map<String, Map<String, Object>> metadata) throws MetadataResolutionException {
    final Set<String> removed = new LinkedHashSet<>();
    for (final SubordinateStatementJwt statement : chain.getSubordinateStatements()) {
      final TrustChainConstraints constraints = statement.getClaimsSet().getTrustChainConstraints();
      if (constraints == null || constraints.allowedEntityTypes() == null) {
        continue;
      }
      final List<String> allowed = constraints.allowedEntityTypes();
      for (final String type : List.copyOf(metadata.keySet())) {
        if (!FEDERATION_ENTITY.equals(type) && !allowed.contains(type)) {
          metadata.remove(type);
          removed.add(type);
        }
      }
    }
    if (removed.isEmpty()) {
      return;
    }
    log.debug("Removed Entity Types {} from the metadata of '{}' (allowed_entity_types)", removed,
        chain.getSubject());
    if (metadata.isEmpty()) {
      throw new MetadataResolutionException(("allowed_entity_types removes all Entity Types %s of %s, so no metadata "
          + "is left").formatted(removed, chain.getSubject()));
    }
  }

  /**
   * Combines the metadata policies of the chain per Entity Type, from the Trust Anchor down.
   *
   * @param chain the trust chain
   * @return the combined policy by Entity Type Identifier
   * @throws MetadataResolutionException if a policy cannot be parsed or the policies cannot be combined
   */
  private @NonNull Map<String, MetadataPolicy> combinedPolicies(final @NonNull TrustChain chain)
      throws MetadataResolutionException {
    final Set<String> crit = new LinkedHashSet<>();
    for (final SubordinateStatementJwt statement : chain.getSubordinateStatements()) {
      final List<String> statementCrit = statement.getClaimsSet().getMetadataPolicyCrit();
      if (statementCrit != null) {
        crit.addAll(statementCrit);
      }
    }
    final Map<String, List<com.nimbusds.openid.connect.sdk.federation.policy.MetadataPolicy>> policies =
        new LinkedHashMap<>();
    for (final SubordinateStatementJwt statement : chain.getSubordinateStatements().reversed()) {
      final Map<String, Map<String, Object>> statementPolicies = statement.getClaimsSet().getMetadataPolicies();
      if (statementPolicies == null) {
        continue;
      }
      for (final Map.Entry<String, Map<String, Object>> entry : statementPolicies.entrySet()) {
        try {
          policies.computeIfAbsent(entry.getKey(), k -> new ArrayList<>())
              .add(MetadataPolicy.parse(entry.getValue(), crit));
          log.debug("Using the {} metadata policy of {} for '{}'", entry.getKey(), statement.getIssuer(),
              chain.getSubject());
        }
        catch (final ParseException | PolicyViolationException e) {
          throw new MetadataResolutionException("The %s metadata policy of %s is not valid: %s"
              .formatted(entry.getKey(), statement.getIssuer(), e.getMessage()), e);
        }
      }
    }
    final Map<String, MetadataPolicy> combined = new LinkedHashMap<>();
    for (final Map.Entry<String, List<com.nimbusds.openid.connect.sdk.federation.policy.MetadataPolicy>> entry
        : policies.entrySet()) {
      try {
        combined.put(entry.getKey(), MetadataPolicy.combine(entry.getValue()));
      }
      catch (final PolicyViolationException e) {
        throw new MetadataResolutionException("The %s metadata policies of %s cannot be combined: %s"
            .formatted(entry.getKey(), chain, e.getMessage()), e);
      }
    }
    return combined;
  }

}
