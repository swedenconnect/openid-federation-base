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
package se.swedenconnect.oidf.base.spring.autoconfigure.entity;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyRevocation;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.client.auth.PrivateKeyJwtAuthentication;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.nimbus.federation.TrustMarkOwner;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.publish.EntityConfigurationTemplate;
import se.swedenconnect.oidf.base.publish.EntityConfigurationTrustMark;
import se.swedenconnect.oidf.base.publish.MetadataFactory;
import se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustedEntities;
import se.swedenconnect.oidf.base.trust.TrustedEntity;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;
import se.swedenconnect.security.credential.factory.PkiCredentialFactory;

import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Creates a {@link FederationEntity} from its properties and the beans it needs, with messages that name the property.
 *
 * @author Martin Lindström
 */
final class FederationEntityFactory {

  /** The prefix of the names of the beans of the entities, followed by the name of the entity. */
  static final String ENTITY_BEAN_PREFIX = OidfEntityAutoConfiguration.ENTITY_BEAN_PREFIX;

  // Hidden
  private FederationEntityFactory() {
  }

  /**
   * Creates an entity.
   *
   * @param name the name of the entity
   * @param properties the checked properties of the entity
   * @param property the property that holds the entity, for the messages
   * @param beanFactory the bean factory
   * @return the entity
   * @throws IllegalStateException if the settings cannot be used
   */
  static @NonNull FederationEntity create(final @NonNull String name, final @NonNull EntityProperties properties,
      final @NonNull String property, final @NonNull ListableBeanFactory beanFactory) {
    final ClockSettings clockSettings = beanFactory.getBean(ClockSettings.class);
    final EntityID entityId = TrustedEntities.entityId(properties.getEntityId(), property + ".entity-id");
    final CredentialFederationEntityKeys keys = keys(properties.getKeys(), property + ".keys",
        beanFactory.getBean(PkiCredentialFactory.class), clockSettings);

    final EntityProperties.EntityConfiguration configuration = properties.getEntityConfiguration();
    final String configurationProperty = property + ".entity-configuration";
    final Supplier<EntityConfigurationTemplate> templateSource =
        templateSource(entityId, configuration, configurationProperty, beanFactory);
    final EntityConfigurationTemplate template = templateSource.get();
    final boolean factories = configuration.getMetadata().stream().anyMatch(m -> m.getFactory() != null);

    final FederationClient baseClient = baseClient(beanFactory);
    final FederationClient client = properties.isClientAuthentication()
        ? baseClient.withClientAuthentication(new PrivateKeyJwtAuthentication(entityId, keys, null, clockSettings))
        : null;

    EntityConfigurationProvider provider = null;
    if (properties.getPublishing().isEnabled()) {
      try {
        provider = new EntityConfigurationProvider(template, keys, configuration.getLifetime(),
            configuration.getRenewalInterval(), configuration.getRenewalFactor(),
            trustMarks(configuration, configurationProperty), configuration.getTrustMarkRetryInterval(),
            client != null ? client : baseClient, beanFactory.getBean(FederationListeners.class), clockSettings);
      }
      catch (final IllegalArgumentException e) {
        throw new IllegalStateException("%s is invalid: %s".formatted(configurationProperty, e.getMessage()), e);
      }
    }
    return new FederationEntity(name, keys, template, factories ? templateSource : null, provider, client);
  }

  /**
   * Gives the federation client that the starter or the application created, which does not authenticate as any of
   * the entities.
   *
   * @param beanFactory the bean factory
   * @return the client
   * @throws IllegalStateException if there is not exactly one such client
   */
  static @NonNull FederationClient baseClient(final @NonNull ListableBeanFactory beanFactory) {
    final List<String> names = Arrays.stream(beanFactory.getBeanNamesForType(FederationClient.class))
        .filter(n -> !n.startsWith(ENTITY_BEAN_PREFIX))
        .toList();
    if (names.size() != 1) {
      throw new IllegalStateException("Expected one FederationClient bean besides those of the entities, found %s"
          .formatted(names));
    }
    return beanFactory.getBean(names.getFirst(), FederationClient.class);
  }

  /**
   * Creates the Federation Entity Keys.
   *
   * @param properties the key settings
   * @param property the property that holds them, for the messages
   * @param credentialFactory creates the credentials
   * @param clockSettings the clock settings, whose clock decides the key lifecycle
   * @return the keys
   * @throws IllegalStateException if the settings cannot be used
   */
  private static @NonNull CredentialFederationEntityKeys keys(final EntityProperties.@NonNull Keys properties,
      final @NonNull String property, final @NonNull PkiCredentialFactory credentialFactory,
      final @NonNull ClockSettings clockSettings) {
    final List<PkiCredential> credentials = new ArrayList<>();
    for (int i = 0; i < properties.getCredentials().size(); i++) {
      try {
        credentials.add(credentialFactory.createCredential(properties.getCredentials().get(i)));
      }
      catch (final Exception e) {
        throw new IllegalStateException(
            "%s.credentials[%d] cannot be used: %s".formatted(property, i, e.getMessage()), e);
      }
    }
    CredentialFederationEntityKeys keys =
        new CredentialFederationEntityKeys(new PkiCredentialCollection(credentials, clockSettings.clock()));
    final List<JWK> retiredKeys = new ArrayList<>();
    for (int i = 0; i < properties.getRetiredKeys().size(); i++) {
      retiredKeys.add(retiredKey(properties.getRetiredKeys().get(i), "%s.retired-keys[%d]".formatted(property, i)));
    }
    if (properties.getRetiredKeysResource() != null) {
      final String resourceProperty = property + ".retired-keys-resource";
      try {
        retiredKeys.addAll(
            JWKSet.parse(TrustedEntities.read(properties.getRetiredKeysResource(), resourceProperty)).getKeys());
      }
      catch (final java.text.ParseException e) {
        throw new IllegalStateException("%s is not a JWK Set: %s".formatted(resourceProperty, e.getMessage()), e);
      }
    }
    try {
      if (!retiredKeys.isEmpty()) {
        keys = keys.withRetiredKeys(retiredKeys);
      }
      if (!properties.getAllowedAlgorithms().isEmpty()) {
        keys = keys.withAllowedAlgorithms(properties.getAllowedAlgorithms().stream().map(JWSAlgorithm::parse).toList());
      }
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("%s is invalid: %s".formatted(property, e.getMessage()), e);
    }
    return keys;
  }

  /**
   * Creates the public JWK of a retired key, with its {@code exp} and, if revoked, its revocation.
   *
   * @param retiredKey the checked settings of the key
   * @param property the property that holds the key, for the messages
   * @return the JWK
   * @throws IllegalStateException if the key is not an RSA or EC key
   */
  private static @NonNull JWK retiredKey(final EntityProperties.@NonNull RetiredKey retiredKey,
      final @NonNull String property) {
    final PublicKey publicKey = retiredKey.getCertificate() != null
        ? retiredKey.getCertificate().getPublicKey()
        : Objects.requireNonNull(retiredKey.getPublicKey());
    final String kid = Objects.requireNonNull(retiredKey.getKid());
    final Date exp = Date.from(Objects.requireNonNull(retiredKey.getExpiresAt()));
    final KeyRevocation revocation = retiredKey.getRevokedAt() != null
        ? new KeyRevocation(Date.from(retiredKey.getRevokedAt()), retiredKey.getRevocationReason() != null
        ? KeyRevocation.Reason.parse(retiredKey.getRevocationReason())
        : null)
        : null;
    if (publicKey instanceof final RSAPublicKey rsa) {
      return new RSAKey.Builder(rsa).keyID(kid).expirationTime(exp).keyRevocation(revocation).build();
    }
    if (publicKey instanceof final ECPublicKey ec) {
      return new ECKey.Builder(Curve.forECParameterSpec(ec.getParams()), ec).keyID(kid).expirationTime(exp)
          .keyRevocation(revocation).build();
    }
    throw new IllegalStateException("%s is a %s key, only RSA and EC keys are supported"
        .formatted(property, publicKey.getAlgorithm()));
  }

  /**
   * Creates the source of the template. The settings and the metadata given as JSON are read once; the metadata
   * factories are asked each time.
   *
   * @param entityId the entity identifier
   * @param configuration the checked settings of the Entity Configuration
   * @param property the property that holds them, for the messages
   * @param beanFactory the bean factory, for the metadata factories
   * @return the source of the template
   * @throws IllegalStateException if the settings cannot be used
   */
  private static @NonNull Supplier<EntityConfigurationTemplate> templateSource(final @NonNull EntityID entityId,
      final EntityProperties.@NonNull EntityConfiguration configuration, final @NonNull String property,
      final @NonNull ListableBeanFactory beanFactory) {
    final List<EntityID> authorityHints = entityIds(configuration.getAuthorityHints(), property + ".authority-hints");
    final List<EntityID> trustAnchorHints =
        entityIds(configuration.getTrustAnchorHints(), property + ".trust-anchor-hints");

    final Map<EntityType, Map<String, Object>> staticMetadata = new LinkedHashMap<>();
    final Map<EntityType, MetadataFactory> factories = new LinkedHashMap<>();
    for (int i = 0; i < configuration.getMetadata().size(); i++) {
      final EntityProperties.Metadata metadata = configuration.getMetadata().get(i);
      final String metadataProperty = "%s.metadata[%d]".formatted(property, i);
      final EntityType entityType = new EntityType(Objects.requireNonNull(metadata.getEntityType()));
      if (staticMetadata.containsKey(entityType) || factories.containsKey(entityType)) {
        throw new IllegalStateException("%s.entity-type %s is given twice".formatted(metadataProperty, entityType));
      }
      if (metadata.getFactory() != null) {
        try {
          factories.put(entityType, beanFactory.getBean(metadata.getFactory(), MetadataFactory.class));
        }
        catch (final NoSuchBeanDefinitionException e) {
          throw new IllegalStateException("%s.factory names no MetadataFactory bean: %s"
              .formatted(metadataProperty, metadata.getFactory()), e);
        }
      }
      else if (metadata.getJson() != null) {
        staticMetadata.put(entityType, jsonObject(metadata.getJson(), metadataProperty + ".json"));
      }
      else {
        final String resourceProperty = metadataProperty + ".json-resource";
        staticMetadata.put(entityType, jsonObject(
            TrustedEntities.read(Objects.requireNonNull(metadata.getJsonResource()), resourceProperty),
            resourceProperty));
      }
    }

    final Map<String, List<EntityID>> trustMarkIssuers = new LinkedHashMap<>();
    for (int i = 0; i < configuration.getTrustMarkIssuers().size(); i++) {
      final TrustProperties.TrustMarkIssuers issuers = configuration.getTrustMarkIssuers().get(i);
      trustMarkIssuers.computeIfAbsent(Objects.requireNonNull(issuers.getType()), t -> new ArrayList<>())
          .addAll(entityIds(issuers.getIssuers(), "%s.trust-mark-issuers[%d].issuers".formatted(property, i)));
    }
    final Map<String, TrustMarkOwner> trustMarkOwners = new LinkedHashMap<>();
    for (int i = 0; i < configuration.getTrustMarkOwners().size(); i++) {
      final EntityProperties.TrustMarkOwner owner = configuration.getTrustMarkOwners().get(i);
      final TrustedEntity trusted =
          TrustedEntities.create(owner, "%s.trust-mark-owners[%d]".formatted(property, i));
      trustMarkOwners.put(Objects.requireNonNull(owner.getType()),
          new TrustMarkOwner(trusted.getEntityId(), trusted.getKeys()));
    }
    final Map<String, Object> claims = new LinkedHashMap<>();
    final Set<String> criticalClaims = new LinkedHashSet<>();
    for (int i = 0; i < configuration.getAdditionalClaims().size(); i++) {
      final EntityProperties.Claim claim = configuration.getAdditionalClaims().get(i);
      final String name = Objects.requireNonNull(claim.getName());
      claims.put(name, jsonValue(Objects.requireNonNull(claim.getJson()),
          "%s.additional-claims[%d].json".formatted(property, i)));
      if (claim.isCritical()) {
        criticalClaims.add(name);
      }
    }

    return () -> {
      final Map<EntityType, Map<String, Object>> metadata = new LinkedHashMap<>(staticMetadata);
      factories.forEach((entityType, factory) -> metadata.put(entityType, factory.getMetadata()));
      try {
        return new EntityConfigurationTemplate(entityId, authorityHints.isEmpty() ? null : authorityHints,
            trustAnchorHints.isEmpty() ? null : trustAnchorHints, metadata,
            trustMarkIssuers.isEmpty() ? null : trustMarkIssuers, trustMarkOwners.isEmpty() ? null : trustMarkOwners,
            claims.isEmpty() ? null : claims, criticalClaims.isEmpty() ? null : criticalClaims);
      }
      catch (final IllegalArgumentException e) {
        throw new IllegalStateException("%s is invalid: %s".formatted(property, e.getMessage()), e);
      }
    };
  }

  /**
   * Creates the trust marks to fetch.
   *
   * @param configuration the checked settings of the Entity Configuration
   * @param property the property that holds them, for the messages
   * @return the trust marks, or {@code null} if there are none
   */
  private static @Nullable List<EntityConfigurationTrustMark> trustMarks(
      final EntityProperties.@NonNull EntityConfiguration configuration, final @NonNull String property) {
    if (configuration.getTrustMarks().isEmpty()) {
      return null;
    }
    final List<EntityConfigurationTrustMark> trustMarks = new ArrayList<>();
    for (int i = 0; i < configuration.getTrustMarks().size(); i++) {
      final EntityProperties.TrustMark trustMark = configuration.getTrustMarks().get(i);
      final String trustMarkProperty = "%s.trust-marks[%d]".formatted(property, i);
      try {
        trustMarks.add(new EntityConfigurationTrustMark(
            TrustedEntities.entityId(trustMark.getIssuer(), trustMarkProperty + ".issuer"),
            Objects.requireNonNull(trustMark.getType()), trustMark.getRefreshInterval(),
            trustMark.getRefreshFactor()));
      }
      catch (final IllegalArgumentException e) {
        throw new IllegalStateException("%s is invalid: %s".formatted(trustMarkProperty, e.getMessage()), e);
      }
    }
    return trustMarks;
  }

  /**
   * Parses checked entity identifiers.
   *
   * @param values the values
   * @param property the property that holds them, for the messages
   * @return the entity identifiers
   */
  private static @NonNull List<EntityID> entityIds(final @NonNull List<String> values,
      final @NonNull String property) {
    final List<EntityID> entityIds = new ArrayList<>();
    for (int i = 0; i < values.size(); i++) {
      entityIds.add(TrustedEntities.entityId(values.get(i), "%s[%d]".formatted(property, i)));
    }
    return entityIds;
  }

  /**
   * Parses a JSON object.
   *
   * @param json the JSON
   * @param property the property, for the message
   * @return the object
   * @throws IllegalStateException if the value is not a JSON object
   */
  private static @NonNull Map<String, Object> jsonObject(final @NonNull String json, final @NonNull String property) {
    try {
      return JSONObjectUtils.parse(json);
    }
    catch (final ParseException e) {
      throw new IllegalStateException("%s is not a JSON object: %s".formatted(property, e.getMessage()), e);
    }
  }

  /**
   * Parses a JSON value of any kind.
   *
   * @param json the JSON
   * @param property the property, for the message
   * @return the value
   * @throws IllegalStateException if the value is not valid JSON, or is null
   */
  private static @NonNull Object jsonValue(final @NonNull String json, final @NonNull String property) {
    final Object value;
    try {
      value = JSONObjectUtils.parse("{\"value\":" + json + "}").get("value");
    }
    catch (final ParseException e) {
      throw new IllegalStateException("%s is not a JSON value: %s".formatted(property, e.getMessage()), e);
    }
    if (value == null) {
      throw new IllegalStateException("%s must not be null".formatted(property));
    }
    return value;
  }

}
