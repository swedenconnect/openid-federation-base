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
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.builder.IntermediateEntityConfigurationBuilder;
import se.swedenconnect.oidf.base.builder.LeafEntityConfigurationBuilder;
import se.swedenconnect.oidf.base.builder.SubordinateStatementBuilder;
import se.swedenconnect.oidf.base.builder.TrustAnchorEntityConfigurationBuilder;
import se.swedenconnect.oidf.base.client.CacheMode;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.SubordinateListingFilter;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.HistoricalKeysJwt;
import se.swedenconnect.oidf.base.model.ResolveResponseJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;
import se.swedenconnect.oidf.base.model.TrustMarkStatusResponseJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.security.credential.BasicCredential;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;

import java.net.URI;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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

  private final Map<EntityID, List<EntityID>> authorityHints = new HashMap<>();

  private final Map<EntityID, Map<EntityID, Subordinate>> subordinates = new LinkedHashMap<>();

  private final Set<EntityID> hosted = new HashSet<>();

  private final Set<EntityID> unavailable = new HashSet<>();

  private final Set<EntityID> noIntermediateFilter = new HashSet<>();

  private final List<String> calls = new ArrayList<>();

  private final Map<EntityID, String> criticalClaims = new HashMap<>();

  private final Set<List<EntityID>> expired = new HashSet<>();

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
   * Gives the trusted entity for an entity, with its current public keys.
   */
  public TrustedEntity trusted(final String entity) {
    return TrustedEntity.of(id(entity), this.keys(id(entity)).getJwkSet());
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
    final Map<String, Object> federationEntity = new LinkedHashMap<>();
    if (this.subordinates.containsKey(entityId)) {
      federationEntity.put("federation_fetch_endpoint", entityId.getValue() + "/fetch");
      federationEntity.put("federation_list_endpoint", entityId.getValue() + "/list");
    }
    else {
      federationEntity.put("organization_name", "Leaf");
    }
    final String critical = this.criticalClaims.get(entityId);
    try {
      if (hints.isEmpty()) {
        final TrustAnchorEntityConfigurationBuilder builder =
            new TrustAnchorEntityConfigurationBuilder(entityId, this.keys(entityId))
                .clockSettings(CLOCK).metadata(EntityType.FEDERATION_ENTITY, federationEntity);
        return critical != null ? builder.criticalClaim(critical, true).build() : builder.build();
      }
      if (this.subordinates.containsKey(entityId)) {
        final IntermediateEntityConfigurationBuilder builder =
            new IntermediateEntityConfigurationBuilder(entityId, this.keys(entityId))
                .clockSettings(CLOCK).authorityHints(hints).metadata(EntityType.FEDERATION_ENTITY, federationEntity);
        return critical != null ? builder.criticalClaim(critical, true).build() : builder.build();
      }
      final LeafEntityConfigurationBuilder builder = new LeafEntityConfigurationBuilder(entityId, this.keys(entityId))
          .clockSettings(CLOCK).authorityHints(hints).metadata(EntityType.FEDERATION_ENTITY, federationEntity);
      return critical != null ? builder.criticalClaim(critical, true).build() : builder.build();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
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
              : CLOCK)
          .constraints(subordinate.constraints());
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
    if (intermediates && this.noIntermediateFilter.contains(entity)) {
      throw new FederationFetchException(FetchError.httpStatus(400, "unsupported_parameter", "Unsupported"));
    }
    return this.subordinates.getOrDefault(entity, Map.of()).keySet().stream()
        .filter(s -> !intermediates || this.subordinates.containsKey(s))
        .toList();
  }

  @Override
  public @NonNull TrustMarkJwt trustMark(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @NonNull EntityID subject) {
    throw new UnsupportedOperationException();
  }

  @Override
  public @NonNull List<EntityID> trustMarkedListing(final @NonNull URI endpoint, final @NonNull String trustMarkType,
      final @Nullable EntityID subject) {
    throw new UnsupportedOperationException();
  }

  @Override
  public @NonNull TrustMarkStatusResponseJwt trustMarkStatus(final @NonNull URI endpoint,
      final @NonNull TrustMarkJwt trustMark) {
    throw new UnsupportedOperationException();
  }

  @Override
  public @NonNull ResolveResponseJwt resolve(final @NonNull URI endpoint, final @NonNull EntityID subject,
      final @NonNull List<EntityID> trustAnchors, final @NonNull List<EntityType> entityTypes) {
    throw new UnsupportedOperationException();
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
      try {
        final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        final PkiCredential credential = new BasicCredential(generator.generateKeyPair());
        credential.getMetadata().setKeyId(id.getValue() + "#1");
        return new CredentialFederationEntityKeys(
            new PkiCredentialCollection(List.of(credential), Clock.fixed(NOW, ZoneOffset.UTC)));
      }
      catch (final Exception e) {
        throw new IllegalStateException(e);
      }
    });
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
