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
package se.swedenconnect.oidf.base.trust;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.builder.AbstractEntityConfigurationBuilder;
import se.swedenconnect.oidf.base.builder.IntermediateEntityConfigurationBuilder;
import se.swedenconnect.oidf.base.builder.LeafEntityConfigurationBuilder;
import se.swedenconnect.oidf.base.builder.SubordinateStatementBuilder;
import se.swedenconnect.oidf.base.builder.TrustAnchorEntityConfigurationBuilder;
import se.swedenconnect.oidf.base.builder.TrustMarkBuilder;
import se.swedenconnect.oidf.base.client.CacheMode;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.SubordinateListingFilter;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.HistoricalKeysJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TrustMarkDelegationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;
import se.swedenconnect.security.credential.BasicCredential;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;

import java.net.URI;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * An in-memory federation for the tests, which answers as a federation client. Entity Configurations and Subordinate
 * Statements are built and signed when they are requested. Entities with subordinates publish a fetch and a list
 * endpoint at {@code /fetch} and {@code /list} under their entity identifier.
 *
 * @author Martin Lindström
 */
public class TestFederation implements FederationClient {

  public static final Instant NOW = Instant.parse("2026-11-25T12:00:00Z");

  public static final ClockSettings CLOCK = ClockSettings.defaults().withClock(Clock.fixed(NOW, ZoneOffset.UTC));

  private final Map<EntityID, CredentialFederationEntityKeys> keys = new HashMap<>();

  private final Map<EntityID, List<PkiCredential>> credentials = new HashMap<>();

  private ClockSettings clock = CLOCK;

  private final Map<EntityID, Integer> keyGeneration = new HashMap<>();

  private final Map<EntityID, List<EntityID>> authorityHints = new HashMap<>();

  private final Map<EntityID, Map<EntityID, Subordinate>> subordinates = new LinkedHashMap<>();

  private final Set<EntityID> hosted = new HashSet<>();

  private final Set<EntityID> unavailable = new HashSet<>();

  private final Set<EntityID> noIntermediateFilter = new HashSet<>();

  private final Set<EntityID> unknownIntermediates = new HashSet<>();

  private final Set<EntityID> noEntityTypeFilter = new HashSet<>();

  private final List<String> calls = new ArrayList<>();

  private final Map<EntityID, String> criticalClaims = new HashMap<>();

  private final Set<List<EntityID>> expired = new HashSet<>();

  private final Map<EntityID, List<TrustMarkJwt>> trustMarks = new HashMap<>();

  private final Map<EntityID, Map<String, List<EntityID>>> trustMarkIssuers = new HashMap<>();

  private final Map<EntityID, Map<String, TrustMarkOwner>> trustMarkOwners = new HashMap<>();

  private final Set<EntityID> statusEndpoints = new HashSet<>();

  private final Set<EntityID> statusUnavailable = new HashSet<>();

  private final Set<EntityID> trustMarkEndpoints = new HashSet<>();

  private final Set<EntityID> resolveEndpoints = new HashSet<>();

  private @Nullable String resolveResponse;

  private final Map<EntityID, List<TrustMarkJwt>> heldByIssuers = new HashMap<>();

  private final Map<String, String> statuses = new HashMap<>();

  private @Nullable Instant statusIssuedAt;

  private final Map<List<EntityID>, Map<String, Map<String, Object>>> policies = new HashMap<>();

  private final Map<List<EntityID>, List<URI>> registrationPolicies = new HashMap<>();

  private final Map<EntityID, String> entityTypes = new HashMap<>();

  /**
   * How a superior registers a subordinate.
   */
  record Subordinate(@Nullable TrustChainConstraints constraints, @Nullable String ecLocation,
      @Nullable EntityID statementSubject) {
  }

  /**
   * Registers a subordinate, and adds the superior to the subordinate's {@code authority_hints}.
   */
  public TestFederation subordinate(final String superior, final String subject) {
    return this.subordinate(superior, subject, null);
  }

  /**
   * Registers a subordinate with constraints.
   */
  public TestFederation subordinate(final String superior, final String subject,
      final @Nullable TrustChainConstraints constraints) {
    this.register(superior, subject, new Subordinate(constraints, null, null));
    this.authorityHints.computeIfAbsent(id(subject), k -> new ArrayList<>()).add(id(superior));
    return this;
  }

  /**
   * Registers a subordinate whose Entity Configuration is hosted by the superior, with an {@code https} or data URL
   * {@code ec_location}, and is not published at the configuration endpoint.
   */
  public TestFederation hosted(final String superior, final String subject, final boolean dataUrl) {
    this.hosted.add(id(subject));
    this.authorityHints.computeIfAbsent(id(subject), k -> new ArrayList<>()).add(id(superior));
    final String ecLocation = dataUrl
        ? "data:application/entity-statement+jwt," + this.buildEntityConfiguration(id(subject)).serialize()
        : superior + "/hosted/" + id(subject).getValue().substring("https://".length());
    this.register(superior, subject, new Subordinate(null, ecLocation, null));
    return this;
  }

  /**
   * Makes the superior's statement about the subject be about another entity.
   */
  public void wrongStatementSubject(final String superior, final String subject, final String other) {
    this.register(superior, subject, new Subordinate(null, null, id(other)));
  }

  /**
   * Adds an authority hint without the superior knowing the entity.
   */
  public TestFederation authorityHint(final String entity, final String superior) {
    this.authorityHints.computeIfAbsent(id(entity), k -> new ArrayList<>()).add(id(superior));
    return this;
  }

  /**
   * Puts a metadata policy for an Entity Type in the superior's statement about the subject.
   */
  public void policy(final String superior, final String subject, final String entityType,
      final Map<String, Object> policy) {
    this.policies.computeIfAbsent(List.of(id(superior), id(subject)), k -> new LinkedHashMap<>())
        .put(entityType, policy);
  }

  /**
   * Puts a {@code registration_policy} claim in the superior's statement about the subject.
   */
  public TestFederation registrationPolicy(final String superior, final String subject, final String... policies) {
    this.registrationPolicies.put(List.of(id(superior), id(subject)),
        Arrays.stream(policies).map(URI::create).toList());
    return this;
  }

  /**
   * Gives an entity the metadata of the given Entity Type instead of {@code federation_entity} metadata.
   */
  public TestFederation entityType(final String entity, final String entityType) {
    this.entityTypes.put(id(entity), entityType);
    return this;
  }

  /**
   * Makes all requests to an entity fail.
   */
  public void unavailable(final String entity) {
    this.unavailable.add(id(entity));
  }

  /**
   * Makes the listing endpoint of an entity reject the {@code intermediate} filter.
   */
  public void noIntermediateFilter(final String entity) {
    this.noIntermediateFilter.add(id(entity));
  }

  /**
   * Makes the listing endpoint of an entity accept the {@code intermediate} filter without applying it, as a
   * responder that does not know which subordinates are Intermediates.
   */
  public void unknownIntermediates(final String entity) {
    this.unknownIntermediates.add(id(entity));
  }

  /**
   * Makes the listing endpoint of an entity reject the {@code entity_type} filter.
   */
  public void noEntityTypeFilter(final String entity) {
    this.noEntityTypeFilter.add(id(entity));
  }

  /**
   * Makes the Entity Configuration of an entity hold a claim of its own, listed in {@code crit}.
   */
  public void criticalClaim(final String entity, final String claimName) {
    this.criticalClaims.put(id(entity), claimName);
  }

  /**
   * Makes the superior's statement about the subject expired.
   */
  public void expired(final String superior, final String subject) {
    this.expired.add(List.of(id(superior), id(subject)));
  }

  /**
   * Gives an entity new keys, which statements built after this call use.
   */
  public void newKeys(final String entity) {
    this.keys.remove(id(entity));
  }

  /**
   * Issues a trust mark and puts it in the subject's Entity Configuration.
   *
   * @param lifetime the lifetime, or {@code null} for no expiration time
   */
  public TrustMarkJwt issueTrustMark(final String issuer, final String subject, final String type,
      final @Nullable Duration lifetime) {
    return this.issueTrustMark(issuer, subject, type, lifetime, null, this.clock);
  }

  /**
   * Issues a trust mark with a delegation from an owner, and puts it in the subject's Entity Configuration.
   */
  public TrustMarkJwt issueDelegatedTrustMark(final String owner, final String issuer, final String subject,
      final String type) {
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", owner);
    claims.put("sub", issuer);
    claims.put("trust_mark_type", type);
    claims.put("iat", NOW.minus(Duration.ofDays(1)).getEpochSecond());
    try {
      final TrustMarkDelegationJwt delegation = TrustMarkDelegationJwt.parse(this.keys(id(owner))
          .sign(JWTClaimsSet.parse(claims), new JOSEObjectType("trust-mark-delegation+jwt")).serialize());
      return this.issueTrustMark(issuer, subject, type, Duration.ofDays(30), delegation, this.clock);
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Issues a trust mark that has expired, and puts it in the subject's Entity Configuration.
   */
  public void issueExpiredTrustMark(final String issuer, final String subject, final String type) {
    this.issueTrustMark(issuer, subject, type, Duration.ofDays(1), null,
        ClockSettings.defaults().withClock(Clock.fixed(NOW.minus(Duration.ofDays(2)), ZoneOffset.UTC)));
  }

  private TrustMarkJwt issueTrustMark(final String issuer, final String subject, final String type,
      final @Nullable Duration lifetime, final @Nullable TrustMarkDelegationJwt delegation,
      final ClockSettings clock) {
    try {
      final TrustMarkBuilder builder = new TrustMarkBuilder(id(issuer), id(subject), type, this.keys(id(issuer)))
          .clockSettings(clock).delegation(delegation);
      final TrustMarkJwt trustMark = lifetime != null ? builder.lifetime(lifetime).build()
          : builder.noExpiration().build();
      this.trustMarks.computeIfAbsent(id(subject), k -> new ArrayList<>()).add(trustMark);
      return trustMark;
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Lists the issuers that a Trust Anchor trusts for a trust mark type.
   */
  public TestFederation trustMarkIssuers(final String trustAnchor, final String type, final String... issuers) {
    this.trustMarkIssuers.computeIfAbsent(id(trustAnchor), k -> new LinkedHashMap<>()).put(type, ids(issuers));
    return this;
  }

  /**
   * Lists the owner of a trust mark type in a Trust Anchor's Entity Configuration.
   */
  public void trustMarkOwner(final String trustAnchor, final String type, final String owner) {
    this.trustMarkOwners.computeIfAbsent(id(trustAnchor), k -> new LinkedHashMap<>())
        .put(type, new TrustMarkOwner(id(owner), this.keys(id(owner)).getJwkSet()));
  }

  /**
   * Makes an entity publish a trust mark status endpoint at {@code /status}.
   */
  public TestFederation statusEndpoint(final String entity) {
    this.statusEndpoints.add(id(entity));
    return this;
  }

  /**
   * Makes an entity publish a trust mark endpoint at {@code /trust-mark}.
   */
  public TestFederation trustMarkEndpoint(final String entity) {
    this.trustMarkEndpoints.add(id(entity));
    return this;
  }

  /**
   * Makes an entity publish a resolve endpoint at {@code /resolve}.
   */
  public TestFederation resolveEndpoint(final String entity) {
    this.resolveEndpoints.add(id(entity));
    return this;
  }

  /**
   * Sets the response that every resolve endpoint gives, or {@code null} to answer {@code not_found}.
   */
  public void resolveResponse(final @Nullable String response) {
    this.resolveResponse = response;
  }

  /**
   * Gives the response of a resolve endpoint, as a compact JWT.
   */
  public String resolveResponse(final URI endpoint, final EntityID subject) throws FederationFetchException {
    final EntityID resolver = owner(endpoint);
    this.calls.add("resolve " + resolver.getValue() + " " + subject.getValue());
    this.checkAvailable(resolver);
    if (this.resolveResponse == null) {
      throw new FederationFetchException(FetchError.httpStatus(404, "not_found", "Unknown subject"));
    }
    return this.resolveResponse;
  }

  /**
   * Issues a trust mark that the issuer gives out at its trust mark endpoint, but that is not put in the subject's
   * Entity Configuration.
   */
  public TrustMarkJwt issueTrustMarkAtIssuer(final String issuer, final String subject, final String type,
      final @Nullable Duration lifetime) {
    final TrustMarkJwt trustMark = this.issueTrustMark(issuer, subject, type, lifetime);
    this.trustMarks.get(id(subject)).remove(trustMark);
    this.heldByIssuers.computeIfAbsent(id(issuer), k -> new ArrayList<>()).add(trustMark);
    return trustMark;
  }

  /**
   * Makes the status endpoint of an entity fail.
   */
  public void statusUnavailable(final String entity) {
    this.statusUnavailable.add(id(entity));
  }

  /**
   * Sets the status of a trust mark; other trust marks are active.
   */
  public void status(final TrustMarkJwt trustMark, final String status) {
    this.statuses.put(trustMark.serialize(), status);
  }

  /**
   * Sets the {@code iat} of the status responses made after this call.
   */
  public void statusIssuedAt(final Instant issuedAt) {
    this.statusIssuedAt = issuedAt;
  }

  /**
   * Gives an entity a new key that is published in its Entity Configuration, but not yet used to sign its statements,
   * as in a key rollover.
   *
   * @return the key identifier of the new key
   */
  public String addUpcomingKey(final String entity) {
    this.keys(id(entity));
    final PkiCredential upcoming = this.newCredential(id(entity));
    upcoming.getMetadata().setActiveFrom(NOW.plus(Duration.ofDays(365)));
    final List<PkiCredential> entityCredentials = this.credentials.get(id(entity));
    entityCredentials.add(upcoming);
    this.keys.put(id(entity), new CredentialFederationEntityKeys(
        new PkiCredentialCollection(List.copyOf(entityCredentials), Clock.fixed(NOW, ZoneOffset.UTC))));
    return upcoming.getMetadata().getKeyId();
  }

  /**
   * Sets the clock that statements built after this call are issued with.
   */
  public void clock(final ClockSettings clockSettings) {
    this.clock = clockSettings;
  }

  /**
   * Signs a JWT as an entity, with header parameters of its own.
   *
   * @param kid the key identifier: of one of the entity's keys, which then signs, or any other value, which is put in
   *     the header of a JWT signed with the entity's current key; {@code null} for the current key
   */
  public String signJwt(final String entity, final JOSEObjectType type, final Map<String, Object> claims,
      final Map<String, Object> headerParameters, final @Nullable String kid) {
    this.keys(id(entity));
    final List<PkiCredential> entityCredentials = this.credentials.get(id(entity));
    final PkiCredential credential = entityCredentials.stream()
        .filter(c -> Objects.equals(kid, c.getMetadata().getKeyId()))
        .findFirst()
        .orElse(entityCredentials.getFirst());
    try {
      final JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
          .type(type)
          .keyID(kid != null ? kid : credential.getMetadata().getKeyId())
          .customParams(headerParameters)
          .build();
      final SignedJWT jwt = new SignedJWT(header, JWTClaimsSet.parse(claims));
      jwt.sign(new ECDSASigner((ECPrivateKey) credential.getPrivateKey()));
      return jwt.serialize();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Gives the trusted entity for an entity, with its current public keys.
   */
  public TrustedEntity trusted(final String entity) {
    return new TrustedEntity(id(entity), this.keys(id(entity)).getJwkSet());
  }

  /**
   * Signs claims as an entity, for statements that the builders do not produce.
   */
  public String sign(final String entity, final Map<String, Object> claims) {
    try {
      return this.keys(id(entity)).sign(JWTClaimsSet.parse(claims),
          new JOSEObjectType("entity-statement+jwt")).serialize();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Gives the calls made, as {@code <kind> <entity> [<subject>]}.
   */
  public List<String> calls() {
    return List.copyOf(this.calls);
  }

  public static EntityID id(final String entityId) {
    return new EntityID(entityId);
  }

  public static List<EntityID> ids(final String... entityIds) {
    return java.util.Arrays.stream(entityIds).map(EntityID::new).toList();
  }

  public EntityConfigurationJwt buildEntityConfiguration(final EntityID entityId) {
    final List<EntityID> hints = this.authorityHints.getOrDefault(entityId, List.of());
    try {
      if (hints.isEmpty()) {
        final TrustAnchorEntityConfigurationBuilder builder =
            new TrustAnchorEntityConfigurationBuilder(entityId, this.keys(entityId));
        this.trustMarkIssuers.getOrDefault(entityId, Map.of()).forEach(builder::trustMarkIssuers);
        this.trustMarkOwners.getOrDefault(entityId, Map.of()).forEach(builder::trustMarkOwner);
        return this.complete(builder, entityId);
      }
      if (this.subordinates.containsKey(entityId)) {
        return this.complete(new IntermediateEntityConfigurationBuilder(entityId, this.keys(entityId))
            .authorityHints(hints), entityId);
      }
      return this.complete(new LeafEntityConfigurationBuilder(entityId, this.keys(entityId))
          .authorityHints(hints), entityId);
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private <B extends AbstractEntityConfigurationBuilder<B>> EntityConfigurationJwt complete(final B builder,
      final EntityID entityId) throws Exception {
    final String entityType = this.entityTypes.get(entityId);
    builder.clockSettings(this.clock).metadata(
        entityType != null ? new EntityType(entityType) : EntityType.FEDERATION_ENTITY,
        entityType != null ? Map.of("client_name", "Leaf") : this.federationEntityMetadata(entityId));
    final String critical = this.criticalClaims.get(entityId);
    if (critical != null) {
      builder.criticalClaim(critical, true);
    }
    for (final TrustMarkJwt trustMark : this.trustMarks.getOrDefault(entityId, List.of())) {
      builder.trustMark(trustMark);
    }
    return builder.build();
  }

  private Map<String, Object> federationEntityMetadata(final EntityID entityId) {
    final Map<String, Object> federationEntity = new LinkedHashMap<>();
    if (this.subordinates.containsKey(entityId)) {
      federationEntity.put("federation_fetch_endpoint", entityId.getValue() + "/fetch");
      federationEntity.put("federation_list_endpoint", entityId.getValue() + "/list");
    }
    else {
      federationEntity.put("organization_name", "Leaf");
    }
    if (this.statusEndpoints.contains(entityId)) {
      federationEntity.put("federation_trust_mark_status_endpoint", entityId.getValue() + "/status");
    }
    if (this.trustMarkEndpoints.contains(entityId)) {
      federationEntity.put("federation_trust_mark_endpoint", entityId.getValue() + "/trust-mark");
    }
    if (this.resolveEndpoints.contains(entityId)) {
      federationEntity.put("federation_resolve_endpoint", entityId.getValue() + "/resolve");
    }
    return federationEntity;
  }

  @Override
  public @NonNull EntityConfigurationJwt entityConfiguration(final @NonNull EntityID entityId,
      final @Nullable String ecLocation) throws FederationFetchException {
    this.calls.add("ec " + entityId.getValue() + (ecLocation != null ? " " + ecLocation : ""));
    this.checkAvailable(entityId);
    if (this.hosted.contains(entityId) && ecLocation == null) {
      throw new FederationFetchException(FetchError.httpStatus(404, "Not found"));
    }
    if (ecLocation != null && ecLocation.startsWith("data:")) {
      return parse(ecLocation.substring(ecLocation.indexOf(',') + 1));
    }
    return this.buildEntityConfiguration(entityId);
  }

  @Override
  public @NonNull SubordinateStatementJwt fetch(final @NonNull URI endpoint, final @NonNull EntityID subject)
      throws FederationFetchException {
    final EntityID superior = owner(endpoint);
    this.calls.add("fetch " + superior.getValue() + " " + subject.getValue());
    this.checkAvailable(superior);
    final Subordinate subordinate = this.subordinates.getOrDefault(superior, Map.of()).get(subject);
    if (subordinate == null) {
      throw new FederationFetchException(FetchError.httpStatus(404, "not_found", "Unknown subject"));
    }
    final EntityID statementSubject = subordinate.statementSubject() != null ? subordinate.statementSubject() : subject;
    try {
      final SubordinateStatementBuilder builder = new SubordinateStatementBuilder(superior, statementSubject,
          this.keys(statementSubject).getJwkSet(), this.keys(superior))
          .clockSettings(this.expired.contains(List.of(superior, subject))
              ? ClockSettings.defaults().withClock(Clock.fixed(NOW.minus(Duration.ofDays(8)), ZoneOffset.UTC))
              : this.clock)
          .constraints(subordinate.constraints())
          .registrationPolicy(this.registrationPolicies.get(List.of(superior, subject)));
      this.policies.getOrDefault(List.of(superior, subject), Map.of())
          .forEach((type, policy) -> builder.metadataPolicy(new EntityType(type), policy));
      if (subordinate.ecLocation() != null) {
        builder.ecLocation(URI.create(subordinate.ecLocation()));
      }
      return builder.build();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public @NonNull List<EntityID> subordinateListing(final @NonNull URI endpoint,
      final @NonNull SubordinateListingFilter filter) throws FederationFetchException {
    final EntityID entity = owner(endpoint);
    final boolean intermediates = Boolean.TRUE.equals(filter.intermediate());
    this.calls.add((intermediates ? "list-intermediates " : "list ") + entity.getValue());
    this.checkAvailable(entity);
    if (intermediates && this.noIntermediateFilter.contains(entity)
        || !filter.entityTypes().isEmpty() && this.noEntityTypeFilter.contains(entity)) {
      throw new FederationFetchException(FetchError.httpStatus(400, "unsupported_parameter", "Unsupported"));
    }
    final boolean filterIntermediates = intermediates && !this.unknownIntermediates.contains(entity);
    return this.subordinates.getOrDefault(entity, Map.of()).keySet().stream()
        .filter(s -> !filterIntermediates || this.subordinates.containsKey(s))
        .toList();
  }

  @Override
  public @NonNull TrustMarkJwt trustMark(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @NonNull EntityID subject) throws FederationFetchException {
    final EntityID issuer = owner(endpoint);
    this.calls.add("trust-mark " + issuer.getValue() + " " + trustMarkType);
    this.checkAvailable(issuer);
    return this.heldByIssuers.getOrDefault(issuer, List.of()).stream()
        .filter(t -> t.getTrustMarkType().equals(trustMarkType) && t.getSubject().equals(subject))
        .reduce((first, second) -> second)
        .orElseThrow(() -> new FederationFetchException(FetchError.httpStatus(404, "not_found", "No trust mark")));
  }

  @Override
  public @NonNull List<EntityID> trustMarkedListing(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @Nullable EntityID subject) {
    throw new UnsupportedOperationException();
  }

  @Override
  public @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull URI endpoint,
      final @NonNull TrustMarkJwt trustMark) throws FederationFetchException {
    final EntityID issuer = owner(endpoint);
    this.calls.add("status " + issuer.getValue() + " " + trustMark.getTrustMarkType());
    this.checkAvailable(issuer);
    if (this.statusUnavailable.contains(issuer)) {
      throw new FederationFetchException(FetchError.connectionError(issuer + " status endpoint is down"));
    }
    final Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", issuer.getValue());
    claims.put("iat", (this.statusIssuedAt != null ? this.statusIssuedAt : NOW).getEpochSecond());
    claims.put("trust_mark", trustMark.serialize());
    claims.put("status", this.statuses.getOrDefault(trustMark.serialize(), "active"));
    try {
      return TrustMarkStatusResponseJwt.parse(this.keys(issuer)
          .sign(JWTClaimsSet.parse(claims), TrustMarkStatusResponseJwt.TYPE).serialize());
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public @NonNull ResolveResponseJwt resolve(final @NonNull URI endpoint, final @NonNull EntityID subject,
      final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes)
      throws FederationFetchException {
    try {
      return ResolveResponseJwt.parse(this.resolveResponse(endpoint, subject));
    }
    catch (final FederationValidationException e) {
      throw new FederationFetchException(FetchError.invalidResponse(e.getMessage()), e);
    }
  }

  @Override
  public @NonNull HistoricalKeysJwt historicalKeys(final @NonNull URI endpoint) {
    throw new UnsupportedOperationException();
  }

  @Override
  public @NonNull FederationClient withCacheMode(final @NonNull CacheMode cacheMode) {
    return this;
  }

  private void register(final String superior, final String subject, final Subordinate subordinate) {
    this.subordinates.computeIfAbsent(id(superior), k -> new LinkedHashMap<>()).put(id(subject), subordinate);
  }

  private void checkAvailable(final EntityID entityId) throws FederationFetchException {
    if (this.unavailable.contains(entityId)) {
      throw new FederationFetchException(FetchError.connectionError(entityId + " is down"));
    }
  }

  private CredentialFederationEntityKeys keys(final EntityID entityId) {
    return this.keys.computeIfAbsent(entityId, id -> {
      final PkiCredential credential = this.newCredential(id);
      this.credentials.put(id, new ArrayList<>(List.of(credential)));
      return new CredentialFederationEntityKeys(
          new PkiCredentialCollection(List.of(credential), Clock.fixed(NOW, ZoneOffset.UTC)));
    });
  }

  private PkiCredential newCredential(final EntityID entityId) {
    try {
      final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"));
      final PkiCredential credential = new BasicCredential(generator.generateKeyPair());
      credential.getMetadata()
          .setKeyId(entityId.getValue() + "#" + this.keyGeneration.merge(entityId, 1, Integer::sum));
      return credential;
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static EntityID owner(final URI endpoint) {
    return new EntityID("https://" + endpoint.getHost());
  }

  private static EntityConfigurationJwt parse(final String jwt) {
    try {
      return EntityConfigurationJwt.parse(jwt);
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

}
