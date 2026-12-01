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
package se.swedenconnect.oidf.base.builder;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.federation.policy.language.OperationName;
import com.nimbusds.openid.connect.sdk.federation.policy.operations.EssentialOperation;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.oidf.base.keys.FederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.SubordinateStatementClaimsSet;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.nimbus.policy.AddOperation;
import se.swedenconnect.oidf.base.nimbus.policy.DefaultOperation;
import se.swedenconnect.oidf.base.nimbus.policy.OneOfOperation;
import se.swedenconnect.oidf.base.nimbus.policy.SubsetOfOperation;
import se.swedenconnect.oidf.base.nimbus.policy.SupersetOfOperation;
import se.swedenconnect.oidf.base.nimbus.policy.ValueOperation;

import java.net.URI;
import java.time.Instant;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Builder for a Subordinate Statement, the statement a Trust Anchor or Intermediate Entity issues about an Immediate
 * Subordinate (OpenID Federation 1.0, Sections 3.1.1 and 3.1.3). It is signed with the issuer's Federation Entity Keys,
 * and its {@code jwks} claim is the subordinate's Federation Entity Keys.
 * <p>
 * The builder also writes the {@code ec_location} claim of OpenID Federation Entity Configuration Hosting 1.0, which
 * tells where the subordinate's Entity Configuration can be obtained. It is never listed in {@code crit}, as that
 * specification recommends.
 * </p>
 * <p>
 * The {@code metadata_policy_crit} claim is never written as an empty array.
 * </p>
 * <p>
 * The builder also writes the {@code registration_policy} claim of OpenID Federation Registration Policy 1.0, and
 * lists it in {@code crit} if asked to.
 * </p>
 *
 * @author Martin Lindström
 */
public class SubordinateStatementBuilder
    extends AbstractEntityStatementBuilder<SubordinateStatementBuilder, SubordinateStatementJwt> {

  /** The {@code ec_location} claim name. */
  public static final String EC_LOCATION_CLAIM_NAME = "ec_location";

  /** The prefix of an {@code ec_location} data URL. */
  private static final String DATA_URL_PREFIX = "data:application/entity-statement+jwt,";

  /** The standard metadata policy operators (OpenID Federation 1.0, Section 6.1.3.1). */
  private static final Set<String> STANDARD_OPERATORS = Stream.of(ValueOperation.NAME, AddOperation.NAME,
      DefaultOperation.NAME, OneOfOperation.NAME, SubsetOfOperation.NAME, SupersetOfOperation.NAME,
      EssentialOperation.NAME).map(OperationName::getValue).collect(Collectors.toUnmodifiableSet());

  /** The claims that are set with the named methods of the builder. */
  private static final Set<String> DEFINED_CLAIM_NAMES;

  static {
    final Set<String> names = new HashSet<>(SubordinateStatementClaimsSet.getStandardClaimNames());
    names.add(EC_LOCATION_CLAIM_NAME);
    names.add(SubordinateStatementClaimsSet.REGISTRATION_POLICY_CLAIM_NAME);
    DEFINED_CLAIM_NAMES = Set.copyOf(names);
  }

  /** The issuer. */
  private final EntityID issuer;

  /** The subordinate. */
  private final EntityID subject;

  /** The subordinate's Federation Entity Keys. */
  private final JWKSet subjectJwks;

  /** The metadata policy by Entity Type. */
  private final Map<EntityType, Map<String, Object>> metadataPolicies = new LinkedHashMap<>();

  /** The critical metadata policy operators. */
  private @Nullable List<String> metadataPolicyCrit;

  /** The Trust Chain constraints. */
  private @Nullable TrustChainConstraints constraints;

  /** The fetch endpoint the statement is issued from. */
  private @Nullable URI sourceEndpoint;

  /** The {@code ec_location}. */
  private @Nullable String ecLocation;

  /** The registration policies. */
  private @Nullable List<URI> registrationPolicy;

  /** Whether {@code registration_policy} is listed in {@code crit}. */
  private boolean registrationPolicyCritical;

  /**
   * Constructor.
   *
   * @param issuer the Trust Anchor or Intermediate Entity that issues the statement
   * @param subject the Immediate Subordinate the statement is about
   * @param subjectJwks the subordinate's Federation Entity Keys; only the public keys are included
   * @param keys the issuer's Federation Entity Keys, which sign the statement
   * @throws IllegalArgumentException if an entity identifier is not valid, or the issuer and subject are the same
   */
  public SubordinateStatementBuilder(final @NonNull EntityID issuer, final @NonNull EntityID subject,
      final @NonNull JWKSet subjectJwks, final @NonNull FederationEntityKeys keys) {
    super(keys);
    this.issuer = checkEntityId(issuer, "issuer");
    this.subject = checkEntityId(subject, "subject");
    if (issuer.equals(subject)) {
      throw new IllegalArgumentException("The issuer and subject of a Subordinate Statement must differ");
    }
    this.subjectJwks = Objects.requireNonNull(subjectJwks, "subjectJwks must not be null").toPublicJWKSet();
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull SubordinateStatementBuilder self() {
    return this;
  }

  /**
   * Gets the claim names of OpenID Federation 1.0, Section 3.1, {@code ec_location} and {@code registration_policy}.
   */
  @Override
  protected @NonNull Set<String> getDefinedClaimNames() {
    return DEFINED_CLAIM_NAMES;
  }

  /**
   * Gets {@code registration_policy} if it is to be listed in {@code crit}.
   */
  @Override
  protected @NonNull Set<String> getCriticalDefinedClaimNames() {
    return this.registrationPolicyCritical
        ? Set.of(SubordinateStatementClaimsSet.REGISTRATION_POLICY_CLAIM_NAME)
        : Set.of();
  }

  /**
   * Sets the metadata policy for an Entity Type (OpenID Federation 1.0, Section 6.1). The policy is written as given.
   *
   * @param entityType the Entity Type
   * @param policy the metadata policy, or {@code null} to remove the policy for the Entity Type
   * @return this builder
   */
  public @NonNull SubordinateStatementBuilder metadataPolicy(final @NonNull EntityType entityType,
      final @Nullable Map<String, Object> policy) {
    Objects.requireNonNull(entityType, "entityType must not be null");
    if (policy == null) {
      this.metadataPolicies.remove(entityType);
    }
    else {
      this.metadataPolicies.put(entityType, new LinkedHashMap<>(policy));
    }
    return this;
  }

  /**
   * Sets the {@code metadata_policy_crit} claim, the metadata policy operators beyond the standard ones that must be
   * understood.
   *
   * @param operators the operators, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the list is empty or holds a standard operator
   */
  public @NonNull SubordinateStatementBuilder metadataPolicyCrit(final @Nullable List<String> operators) {
    if (operators != null) {
      if (operators.isEmpty()) {
        throw new IllegalArgumentException("metadataPolicyCrit must not be empty");
      }
      for (final String operator : operators) {
        if (STANDARD_OPERATORS.contains(operator)) {
          throw new IllegalArgumentException(
              "The standard operator %s must not be listed in metadata_policy_crit".formatted(operator));
        }
      }
    }
    this.metadataPolicyCrit = operators == null ? null : List.copyOf(operators);
    return this;
  }

  /**
   * Sets the {@code constraints} claim.
   *
   * @param constraints the Trust Chain constraints, or {@code null} to remove the claim
   * @return this builder
   */
  public @NonNull SubordinateStatementBuilder constraints(final @Nullable TrustChainConstraints constraints) {
    this.constraints = constraints;
    return this;
  }

  /**
   * Sets the {@code registration_policy} claim, the registration policies that the issuer applied when it registered
   * the subject (OpenID Federation Registration Policy 1.0, Section 2). The claim is not listed in {@code crit}.
   *
   * @param registrationPolicy the registration policies, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the list is empty
   */
  public @NonNull SubordinateStatementBuilder registrationPolicy(final @Nullable List<URI> registrationPolicy) {
    return this.registrationPolicy(registrationPolicy, false);
  }

  /**
   * Sets the {@code registration_policy} claim, the registration policies that the issuer applied when it registered
   * the subject (OpenID Federation Registration Policy 1.0, Section 2).
   *
   * @param registrationPolicy the registration policies, or {@code null} to remove the claim
   * @param critical whether the claim is listed in {@code crit}, so that a recipient that does not understand it
   *     rejects the statement
   * @return this builder
   * @throws IllegalArgumentException if the list is empty
   */
  public @NonNull SubordinateStatementBuilder registrationPolicy(final @Nullable List<URI> registrationPolicy,
      final boolean critical) {
    if (registrationPolicy != null && registrationPolicy.isEmpty()) {
      throw new IllegalArgumentException("registrationPolicy must not be empty");
    }
    this.registrationPolicy = registrationPolicy == null ? null : List.copyOf(registrationPolicy);
    this.registrationPolicyCritical = registrationPolicy != null && critical;
    return this;
  }

  /**
   * Sets the {@code source_endpoint} claim, the fetch endpoint the statement is issued from.
   *
   * @param sourceEndpoint the fetch endpoint, or {@code null} to remove the claim
   * @return this builder
   */
  public @NonNull SubordinateStatementBuilder sourceEndpoint(final @Nullable URI sourceEndpoint) {
    this.sourceEndpoint = sourceEndpoint;
    return this;
  }

  /**
   * Sets the {@code ec_location} claim to a URL: an {@code https} URL where the subordinate's Entity Configuration is
   * published, or a data URL with the media type {@code application/entity-statement+jwt} and no {@code ;base64}.
   *
   * @param ecLocation the location, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the URL is not such an {@code https} URL or data URL
   */
  public @NonNull SubordinateStatementBuilder ecLocation(final @Nullable URI ecLocation) {
    if (ecLocation == null) {
      this.ecLocation = null;
      return this;
    }
    final String value = ecLocation.toString();
    final boolean https = "https".equalsIgnoreCase(ecLocation.getScheme()) && ecLocation.getHost() != null;
    final boolean data = value.regionMatches(true, 0, DATA_URL_PREFIX, 0, DATA_URL_PREFIX.length())
        && value.length() > DATA_URL_PREFIX.length();
    if (!https && !data) {
      throw new IllegalArgumentException(("ec_location '%s' is not an https URL or a data URL with the media type "
          + "application/entity-statement+jwt").formatted(value));
    }
    this.ecLocation = value;
    return this;
  }

  /**
   * Sets the {@code ec_location} claim to a data URL holding the subordinate's Entity Configuration.
   *
   * @param entityConfiguration the subordinate's Entity Configuration
   * @return this builder
   * @throws IllegalArgumentException if the Entity Configuration is not the subordinate's
   */
  public @NonNull SubordinateStatementBuilder ecLocation(final @NonNull EntityConfigurationJwt entityConfiguration) {
    Objects.requireNonNull(entityConfiguration, "entityConfiguration must not be null");
    if (!this.subject.equals(entityConfiguration.getSubject())) {
      throw new IllegalArgumentException("The Entity Configuration is for %s, not for %s"
          .formatted(entityConfiguration.getSubject(), this.subject));
    }
    this.ecLocation = DATA_URL_PREFIX + entityConfiguration.serialize();
    return this;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull SubordinateStatementJwt build() throws FederationSigningException {
    final Instant iat = this.now();
    final SubordinateStatementClaimsSet claimsSet = new SubordinateStatementClaimsSet(this.issuer, this.subject,
        Date.from(iat), Date.from(this.expirationTime(iat)), this.subjectJwks);
    this.writeMetadata(claimsSet);
    final Map<String, Map<String, Object>> policies = new LinkedHashMap<>();
    this.metadataPolicies.forEach((type, policy) -> policies.put(type.getValue(), policy));
    claimsSet.setMetadataPolicies(policies);
    claimsSet.setMetadataPolicyCrit(this.metadataPolicyCrit);
    claimsSet.setTrustChainConstraints(this.constraints);
    claimsSet.setSourceEndpoint(this.sourceEndpoint);
    claimsSet.setClaim(EC_LOCATION_CLAIM_NAME, this.ecLocation);
    claimsSet.setRegistrationPolicy(this.registrationPolicy);
    return toStatement(SubordinateStatementJwt::new,
        this.sign(toJwtClaimsSet(claimsSet), EntityStatementJwt.TYPE));
  }

}
