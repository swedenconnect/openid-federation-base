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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.core.io.Resource;
import se.swedenconnect.oidf.base.spring.autoconfigure.ValidatableProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustedEntityProperties;
import se.swedenconnect.security.credential.config.properties.PkiCredentialConfigurationProperties;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * The settings of one of the application's own entities, under {@code oidf.entity} or {@code oidf.entities.<name>}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class EntityProperties implements ValidatableProperties {

  /**
   * Whether the entity's beans are the primary beans of their types. Required as true on one entity when there are
   * several.
   */
  private boolean primary;

  /**
   * The entity identifier.
   */
  private @Nullable String entityId;

  /**
   * The Federation Entity Keys of the entity.
   */
  private @NonNull Keys keys = new Keys();

  /**
   * Whether the entity authenticates with private_key_jwt at federation endpoints that ask for client
   * authentication.
   */
  private boolean clientAuthentication;

  /**
   * The content of the entity's Entity Configuration.
   */
  private @NonNull EntityConfiguration entityConfiguration = new EntityConfiguration();

  /**
   * The publishing of the entity's Entity Configuration.
   */
  private @NonNull Publishing publishing = new Publishing();

  /**
   * Checks the settings of the entity, its keys, its Entity Configuration and its publishing.
   *
   * @param property the full property that holds the entity
   * @throws IllegalArgumentException if the settings are not valid
   */
  @Override
  public void validate(final @NonNull String property) throws IllegalArgumentException {
    TrustedEntityProperties.validateEntityId(this.entityId, property + ".entity-id");
    this.keys.validate(property + ".keys");
    this.entityConfiguration.validate(property + ".entity-configuration");
    this.publishing.validate(property + ".publishing");
  }

  /**
   * Tells whether the entity's beans are primary.
   *
   * @return whether the entity is primary
   */
  public boolean isPrimary() {
    return this.primary;
  }

  /**
   * Sets whether the entity's beans are primary.
   *
   * @param primary whether the entity is primary
   */
  public void setPrimary(final boolean primary) {
    this.primary = primary;
  }

  /**
   * Gets the entity identifier.
   *
   * @return the entity identifier, or {@code null} if not set
   */
  public @Nullable String getEntityId() {
    return this.entityId;
  }

  /**
   * Sets the entity identifier.
   *
   * @param entityId the entity identifier
   */
  public void setEntityId(final @Nullable String entityId) {
    this.entityId = entityId;
  }

  /**
   * Gets the Federation Entity Keys.
   *
   * @return the keys
   */
  public @NonNull Keys getKeys() {
    return this.keys;
  }

  /**
   * Sets the Federation Entity Keys.
   *
   * @param keys the keys
   */
  public void setKeys(final @NonNull Keys keys) {
    this.keys = keys;
  }

  /**
   * Tells whether the entity authenticates at federation endpoints.
   *
   * @return whether the entity authenticates
   */
  public boolean isClientAuthentication() {
    return this.clientAuthentication;
  }

  /**
   * Sets whether the entity authenticates at federation endpoints.
   *
   * @param clientAuthentication whether the entity authenticates
   */
  public void setClientAuthentication(final boolean clientAuthentication) {
    this.clientAuthentication = clientAuthentication;
  }

  /**
   * Gets the content of the Entity Configuration.
   *
   * @return the content
   */
  public @NonNull EntityConfiguration getEntityConfiguration() {
    return this.entityConfiguration;
  }

  /**
   * Sets the content of the Entity Configuration.
   *
   * @param entityConfiguration the content
   */
  public void setEntityConfiguration(final @NonNull EntityConfiguration entityConfiguration) {
    this.entityConfiguration = entityConfiguration;
  }

  /**
   * Gets the publishing settings.
   *
   * @return the publishing settings
   */
  public @NonNull Publishing getPublishing() {
    return this.publishing;
  }

  /**
   * Sets the publishing settings.
   *
   * @param publishing the publishing settings
   */
  public void setPublishing(final @NonNull Publishing publishing) {
    this.publishing = publishing;
  }

  /**
   * The Federation Entity Keys of an entity.
   */
  public static class Keys implements ValidatableProperties {

    /**
     * The credentials, each a bundle reference, a key store entry or PEM files. Their metadata (key-id,
     * active-from, active-to, revoked-at) drives the key rollover.
     */
    private @NonNull List<PkiCredentialConfigurationProperties> credentials = new ArrayList<>();

    /**
     * Public keys that no longer sign and whose private keys are not kept, published as historical keys.
     */
    private @NonNull List<RetiredKey> retiredKeys = new ArrayList<>();

    /**
     * A JWK Set file with retired keys, each with kid and exp, published as historical keys.
     */
    private @Nullable Resource retiredKeysResource;

    /**
     * The signing algorithms the entity may use, in order of preference. The default is any algorithm the keys
     * support.
     */
    private @NonNull List<String> allowedAlgorithms = new ArrayList<>();

    /**
     * Checks the settings.
     *
     * @param property the full property that holds this object
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      if (this.credentials.isEmpty()) {
        throw new IllegalArgumentException("%s.credentials must not be empty".formatted(property));
      }
      for (int i = 0; i < this.retiredKeys.size(); i++) {
        this.retiredKeys.get(i).validate("%s.retired-keys[%d]".formatted(property, i));
      }
      for (int i = 0; i < this.allowedAlgorithms.size(); i++) {
        if (this.allowedAlgorithms.get(i) == null || this.allowedAlgorithms.get(i).isBlank()) {
          throw new IllegalArgumentException("%s.allowed-algorithms[%d] must not be blank".formatted(property, i));
        }
      }
    }

    /**
     * Gets the credentials.
     *
     * @return the credentials
     */
    public @NonNull List<PkiCredentialConfigurationProperties> getCredentials() {
      return this.credentials;
    }

    /**
     * Sets the credentials.
     *
     * @param credentials the credentials
     */
    public void setCredentials(final @NonNull List<PkiCredentialConfigurationProperties> credentials) {
      this.credentials = credentials;
    }

    /**
     * Gets the retired keys.
     *
     * @return the retired keys
     */
    public @NonNull List<RetiredKey> getRetiredKeys() {
      return this.retiredKeys;
    }

    /**
     * Sets the retired keys.
     *
     * @param retiredKeys the retired keys
     */
    public void setRetiredKeys(final @NonNull List<RetiredKey> retiredKeys) {
      this.retiredKeys = retiredKeys;
    }

    /**
     * Gets the JWK Set file with retired keys.
     *
     * @return the file, or {@code null} if not set
     */
    public @Nullable Resource getRetiredKeysResource() {
      return this.retiredKeysResource;
    }

    /**
     * Sets the JWK Set file with retired keys.
     *
     * @param retiredKeysResource the file
     */
    public void setRetiredKeysResource(final @Nullable Resource retiredKeysResource) {
      this.retiredKeysResource = retiredKeysResource;
    }

    /**
     * Gets the allowed signing algorithms.
     *
     * @return the algorithms, empty for any
     */
    public @NonNull List<String> getAllowedAlgorithms() {
      return this.allowedAlgorithms;
    }

    /**
     * Sets the allowed signing algorithms.
     *
     * @param allowedAlgorithms the algorithms, empty for any
     */
    public void setAllowedAlgorithms(final @NonNull List<String> allowedAlgorithms) {
      this.allowedAlgorithms = allowedAlgorithms;
    }
  }

  /**
   * A public key that no longer signs.
   */
  public static class RetiredKey extends TrustedEntityProperties.KeyProperties {

    /**
     * The time the key stopped signing, published as exp.
     */
    private @Nullable Instant expiresAt;

    /**
     * The time the key was revoked, if it was.
     */
    private @Nullable Instant revokedAt;

    /**
     * Why the key was revoked: unspecified, compromised or superseded.
     */
    private @Nullable String revocationReason;

    /**
     * Checks the settings.
     *
     * @param property the full property that holds the key
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      super.validate(property);
      if (this.expiresAt == null) {
        throw new IllegalArgumentException("%s.expires-at is required".formatted(property));
      }
      if (this.revocationReason != null && this.revokedAt == null) {
        throw new IllegalArgumentException("%s.revocation-reason requires revoked-at".formatted(property));
      }
    }

    /**
     * Gets the time the key stopped signing.
     *
     * @return the time, or {@code null} if not set
     */
    public @Nullable Instant getExpiresAt() {
      return this.expiresAt;
    }

    /**
     * Sets the time the key stopped signing.
     *
     * @param expiresAt the time
     */
    public void setExpiresAt(final @Nullable Instant expiresAt) {
      this.expiresAt = expiresAt;
    }

    /**
     * Gets the time the key was revoked.
     *
     * @return the time, or {@code null} if it was not revoked
     */
    public @Nullable Instant getRevokedAt() {
      return this.revokedAt;
    }

    /**
     * Sets the time the key was revoked.
     *
     * @param revokedAt the time, or {@code null} if it was not revoked
     */
    public void setRevokedAt(final @Nullable Instant revokedAt) {
      this.revokedAt = revokedAt;
    }

    /**
     * Gets why the key was revoked.
     *
     * @return the reason, or {@code null} if not given
     */
    public @Nullable String getRevocationReason() {
      return this.revocationReason;
    }

    /**
     * Sets why the key was revoked.
     *
     * @param revocationReason the reason, or {@code null} if not given
     */
    public void setRevocationReason(final @Nullable String revocationReason) {
      this.revocationReason = revocationReason;
    }
  }

  /**
   * The content of an Entity Configuration and the settings of its signing.
   */
  public static class EntityConfiguration implements ValidatableProperties {

    /**
     * The entity identifiers of the entity's superiors.
     */
    private @NonNull List<String> authorityHints = new ArrayList<>();

    /**
     * The entity identifiers of the Trust Anchors the entity trusts.
     */
    private @NonNull List<String> trustAnchorHints = new ArrayList<>();

    /**
     * The metadata, one entry per Entity Type.
     */
    private @NonNull List<Metadata> metadata = new ArrayList<>();

    /**
     * The trust mark issuers per trust mark type (Trust Anchor only).
     */
    private @NonNull List<TrustProperties.TrustMarkIssuers> trustMarkIssuers = new ArrayList<>();

    /**
     * The trust mark owners per trust mark type (Trust Anchor only).
     */
    private @NonNull List<TrustMarkOwner> trustMarkOwners = new ArrayList<>();

    /**
     * Claims of the entity's own.
     */
    private @NonNull List<Claim> additionalClaims = new ArrayList<>();

    /**
     * The lifetime of a signed Entity Configuration. The default is 7 days.
     */
    private @NonNull Duration lifetime = Duration.ofDays(7);

    /**
     * The share of the lifetime after which the Entity Configuration is signed again. The default is 0.5 when no
     * renewal interval is given.
     */
    private @Nullable Double renewalFactor;

    /**
     * The time after which the Entity Configuration is signed again.
     */
    private @Nullable Duration renewalInterval;

    /**
     * The trust marks that are fetched from their issuers and included.
     */
    private @NonNull List<TrustMark> trustMarks = new ArrayList<>();

    /**
     * The time before a failed trust mark fetch is retried. The default is 5 minutes.
     */
    private @NonNull Duration trustMarkRetryInterval = Duration.ofMinutes(5);

    /**
     * How often the Entity Configuration is refreshed in the background: its metadata is read again from the metadata
     * factories, and its trust marks and signing are renewed when due.
     */
    private @Nullable Duration refreshInterval;

    /**
     * Checks the settings.
     *
     * @param property the full property that holds this object
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      for (int i = 0; i < this.authorityHints.size(); i++) {
        TrustedEntityProperties.validateEntityId(this.authorityHints.get(i),
            "%s.authority-hints[%d]".formatted(property, i));
      }
      for (int i = 0; i < this.trustAnchorHints.size(); i++) {
        TrustedEntityProperties.validateEntityId(this.trustAnchorHints.get(i),
            "%s.trust-anchor-hints[%d]".formatted(property, i));
      }
      for (int i = 0; i < this.metadata.size(); i++) {
        this.metadata.get(i).validate("%s.metadata[%d]".formatted(property, i));
      }
      for (int i = 0; i < this.trustMarkIssuers.size(); i++) {
        final TrustProperties.TrustMarkIssuers issuers = this.trustMarkIssuers.get(i);
        final String issuersProperty = "%s.trust-mark-issuers[%d]".formatted(property, i);
        requireText(issuers.getType(), issuersProperty + ".type");
        for (int j = 0; j < issuers.getIssuers().size(); j++) {
          TrustedEntityProperties.validateEntityId(issuers.getIssuers().get(j),
              "%s.issuers[%d]".formatted(issuersProperty, j));
        }
      }
      for (int i = 0; i < this.trustMarkOwners.size(); i++) {
        final TrustMarkOwner owner = this.trustMarkOwners.get(i);
        final String ownerProperty = "%s.trust-mark-owners[%d]".formatted(property, i);
        requireText(owner.getType(), ownerProperty + ".type");
        owner.validate(ownerProperty);
      }
      for (int i = 0; i < this.additionalClaims.size(); i++) {
        final Claim claim = this.additionalClaims.get(i);
        final String claimProperty = "%s.additional-claims[%d]".formatted(property, i);
        requireText(claim.getName(), claimProperty + ".name");
        requireText(claim.getJson(), claimProperty + ".json");
      }
      for (int i = 0; i < this.trustMarks.size(); i++) {
        final TrustMark trustMark = this.trustMarks.get(i);
        final String trustMarkProperty = "%s.trust-marks[%d]".formatted(property, i);
        TrustedEntityProperties.validateEntityId(trustMark.getIssuer(), trustMarkProperty + ".issuer");
        requireText(trustMark.getType(), trustMarkProperty + ".type");
      }
    }

    /**
     * Gets the authority hints.
     *
     * @return the entity identifiers
     */
    public @NonNull List<String> getAuthorityHints() {
      return this.authorityHints;
    }

    /**
     * Sets the authority hints.
     *
     * @param authorityHints the entity identifiers
     */
    public void setAuthorityHints(final @NonNull List<String> authorityHints) {
      this.authorityHints = authorityHints;
    }

    /**
     * Gets the Trust Anchor hints.
     *
     * @return the entity identifiers
     */
    public @NonNull List<String> getTrustAnchorHints() {
      return this.trustAnchorHints;
    }

    /**
     * Sets the Trust Anchor hints.
     *
     * @param trustAnchorHints the entity identifiers
     */
    public void setTrustAnchorHints(final @NonNull List<String> trustAnchorHints) {
      this.trustAnchorHints = trustAnchorHints;
    }

    /**
     * Gets the metadata entries.
     *
     * @return the entries
     */
    public @NonNull List<Metadata> getMetadata() {
      return this.metadata;
    }

    /**
     * Sets the metadata entries.
     *
     * @param metadata the entries
     */
    public void setMetadata(final @NonNull List<Metadata> metadata) {
      this.metadata = metadata;
    }

    /**
     * Gets the trust mark issuers.
     *
     * @return the issuers per trust mark type
     */
    public @NonNull List<TrustProperties.TrustMarkIssuers> getTrustMarkIssuers() {
      return this.trustMarkIssuers;
    }

    /**
     * Sets the trust mark issuers.
     *
     * @param trustMarkIssuers the issuers per trust mark type
     */
    public void setTrustMarkIssuers(final @NonNull List<TrustProperties.TrustMarkIssuers> trustMarkIssuers) {
      this.trustMarkIssuers = trustMarkIssuers;
    }

    /**
     * Gets the trust mark owners.
     *
     * @return the owners
     */
    public @NonNull List<TrustMarkOwner> getTrustMarkOwners() {
      return this.trustMarkOwners;
    }

    /**
     * Sets the trust mark owners.
     *
     * @param trustMarkOwners the owners
     */
    public void setTrustMarkOwners(final @NonNull List<TrustMarkOwner> trustMarkOwners) {
      this.trustMarkOwners = trustMarkOwners;
    }

    /**
     * Gets the claims of the entity's own.
     *
     * @return the claims
     */
    public @NonNull List<Claim> getAdditionalClaims() {
      return this.additionalClaims;
    }

    /**
     * Sets the claims of the entity's own.
     *
     * @param additionalClaims the claims
     */
    public void setAdditionalClaims(final @NonNull List<Claim> additionalClaims) {
      this.additionalClaims = additionalClaims;
    }

    /**
     * Gets the lifetime of a signed Entity Configuration.
     *
     * @return the lifetime
     */
    public @NonNull Duration getLifetime() {
      return this.lifetime;
    }

    /**
     * Sets the lifetime of a signed Entity Configuration.
     *
     * @param lifetime the lifetime
     */
    public void setLifetime(final @NonNull Duration lifetime) {
      this.lifetime = lifetime;
    }

    /**
     * Gets the share of the lifetime after which the Entity Configuration is signed again.
     *
     * @return the share, or {@code null} for the default
     */
    public @Nullable Double getRenewalFactor() {
      return this.renewalFactor;
    }

    /**
     * Sets the share of the lifetime after which the Entity Configuration is signed again.
     *
     * @param renewalFactor the share, or {@code null} for the default
     */
    public void setRenewalFactor(final @Nullable Double renewalFactor) {
      this.renewalFactor = renewalFactor;
    }

    /**
     * Gets the time after which the Entity Configuration is signed again.
     *
     * @return the time, or {@code null} if not set
     */
    public @Nullable Duration getRenewalInterval() {
      return this.renewalInterval;
    }

    /**
     * Sets the time after which the Entity Configuration is signed again.
     *
     * @param renewalInterval the time, or {@code null} if not set
     */
    public void setRenewalInterval(final @Nullable Duration renewalInterval) {
      this.renewalInterval = renewalInterval;
    }

    /**
     * Gets the trust marks to fetch and include.
     *
     * @return the trust marks
     */
    public @NonNull List<TrustMark> getTrustMarks() {
      return this.trustMarks;
    }

    /**
     * Sets the trust marks to fetch and include.
     *
     * @param trustMarks the trust marks
     */
    public void setTrustMarks(final @NonNull List<TrustMark> trustMarks) {
      this.trustMarks = trustMarks;
    }

    /**
     * Gets the time before a failed trust mark fetch is retried.
     *
     * @return the time
     */
    public @NonNull Duration getTrustMarkRetryInterval() {
      return this.trustMarkRetryInterval;
    }

    /**
     * Sets the time before a failed trust mark fetch is retried.
     *
     * @param trustMarkRetryInterval the time
     */
    public void setTrustMarkRetryInterval(final @NonNull Duration trustMarkRetryInterval) {
      this.trustMarkRetryInterval = trustMarkRetryInterval;
    }

    /**
     * Gets how often the Entity Configuration is refreshed in the background.
     *
     * @return the interval, or {@code null} for no background refresh
     */
    public @Nullable Duration getRefreshInterval() {
      return this.refreshInterval;
    }

    /**
     * Sets how often the Entity Configuration is refreshed in the background.
     *
     * @param refreshInterval the interval, or {@code null} for no background refresh
     */
    public void setRefreshInterval(final @Nullable Duration refreshInterval) {
      this.refreshInterval = refreshInterval;
    }
  }

  /**
   * The metadata of one Entity Type, given by a metadata factory bean, as JSON or as a JSON file.
   */
  public static class Metadata implements ValidatableProperties {

    /**
     * The Entity Type, for example openid_relying_party.
     */
    private @Nullable String entityType;

    /**
     * The name of a MetadataFactory bean that gives the metadata.
     */
    private @Nullable String factory;

    /**
     * The metadata as a JSON object.
     */
    private @Nullable String json;

    /**
     * A file with the metadata as a JSON object.
     */
    private @Nullable Resource jsonResource;

    /**
     * Checks the settings: an Entity Type, and exactly one of factory, json and json-resource.
     *
     * @param property the full property that holds this object
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      requireText(this.entityType, property + ".entity-type");
      final long given = (this.factory != null ? 1 : 0) + (this.json != null ? 1 : 0)
          + (this.jsonResource != null ? 1 : 0);
      if (given != 1) {
        throw new IllegalArgumentException(
            "%s must have exactly one of factory, json and json-resource".formatted(property));
      }
    }

    /**
     * Gets the Entity Type.
     *
     * @return the Entity Type, or {@code null} if not set
     */
    public @Nullable String getEntityType() {
      return this.entityType;
    }

    /**
     * Sets the Entity Type.
     *
     * @param entityType the Entity Type
     */
    public void setEntityType(final @Nullable String entityType) {
      this.entityType = entityType;
    }

    /**
     * Gets the name of the metadata factory bean.
     *
     * @return the name, or {@code null} if not set
     */
    public @Nullable String getFactory() {
      return this.factory;
    }

    /**
     * Sets the name of the metadata factory bean.
     *
     * @param factory the name
     */
    public void setFactory(final @Nullable String factory) {
      this.factory = factory;
    }

    /**
     * Gets the metadata as JSON.
     *
     * @return the JSON, or {@code null} if not set
     */
    public @Nullable String getJson() {
      return this.json;
    }

    /**
     * Sets the metadata as JSON.
     *
     * @param json the JSON
     */
    public void setJson(final @Nullable String json) {
      this.json = json;
    }

    /**
     * Gets the file with the metadata.
     *
     * @return the file, or {@code null} if not set
     */
    public @Nullable Resource getJsonResource() {
      return this.jsonResource;
    }

    /**
     * Sets the file with the metadata.
     *
     * @param jsonResource the file
     */
    public void setJsonResource(final @Nullable Resource jsonResource) {
      this.jsonResource = jsonResource;
    }
  }

  /**
   * The owner of a trust mark type, with the keys it signs delegations with (Trust Anchor only). The owner's entity
   * identifier is given as entity-id.
   */
  public static class TrustMarkOwner extends TrustedEntityProperties {

    /**
     * The trust mark type.
     */
    private @Nullable String type;

    /**
     * Gets the trust mark type.
     *
     * @return the type, or {@code null} if not set
     */
    public @Nullable String getType() {
      return this.type;
    }

    /**
     * Sets the trust mark type.
     *
     * @param type the type
     */
    public void setType(final @Nullable String type) {
      this.type = type;
    }
  }

  /**
   * A claim of the entity's own.
   */
  public static class Claim {

    /**
     * The name of the claim.
     */
    private @Nullable String name;

    /**
     * The value of the claim as JSON, for example a string in quotes, a number or an object.
     */
    private @Nullable String json;

    /**
     * Whether the claim is listed in crit.
     */
    private boolean critical;

    /**
     * Gets the name of the claim.
     *
     * @return the name, or {@code null} if not set
     */
    public @Nullable String getName() {
      return this.name;
    }

    /**
     * Sets the name of the claim.
     *
     * @param name the name
     */
    public void setName(final @Nullable String name) {
      this.name = name;
    }

    /**
     * Gets the value as JSON.
     *
     * @return the JSON, or {@code null} if not set
     */
    public @Nullable String getJson() {
      return this.json;
    }

    /**
     * Sets the value as JSON.
     *
     * @param json the JSON
     */
    public void setJson(final @Nullable String json) {
      this.json = json;
    }

    /**
     * Tells whether the claim is critical.
     *
     * @return whether the claim is listed in crit
     */
    public boolean isCritical() {
      return this.critical;
    }

    /**
     * Sets whether the claim is critical.
     *
     * @param critical whether the claim is listed in crit
     */
    public void setCritical(final boolean critical) {
      this.critical = critical;
    }
  }

  /**
   * A trust mark that the entity fetches from its issuer and includes in its Entity Configuration.
   */
  public static class TrustMark {

    /**
     * The entity identifier of the trust mark issuer.
     */
    private @Nullable String issuer;

    /**
     * The trust mark type.
     */
    private @Nullable String type;

    /**
     * The time after a fetch when the trust mark is fetched again.
     */
    private @Nullable Duration refreshInterval;

    /**
     * The share of the trust mark's lifetime after which it is fetched again.
     */
    private @Nullable Double refreshFactor;

    /**
     * Gets the issuer.
     *
     * @return the issuer, or {@code null} if not set
     */
    public @Nullable String getIssuer() {
      return this.issuer;
    }

    /**
     * Sets the issuer.
     *
     * @param issuer the issuer
     */
    public void setIssuer(final @Nullable String issuer) {
      this.issuer = issuer;
    }

    /**
     * Gets the trust mark type.
     *
     * @return the type, or {@code null} if not set
     */
    public @Nullable String getType() {
      return this.type;
    }

    /**
     * Sets the trust mark type.
     *
     * @param type the type
     */
    public void setType(final @Nullable String type) {
      this.type = type;
    }

    /**
     * Gets the time after a fetch when the trust mark is fetched again.
     *
     * @return the time, or {@code null} if not set
     */
    public @Nullable Duration getRefreshInterval() {
      return this.refreshInterval;
    }

    /**
     * Sets the time after a fetch when the trust mark is fetched again.
     *
     * @param refreshInterval the time, or {@code null} if not set
     */
    public void setRefreshInterval(final @Nullable Duration refreshInterval) {
      this.refreshInterval = refreshInterval;
    }

    /**
     * Gets the share of the trust mark's lifetime after which it is fetched again.
     *
     * @return the share, or {@code null} if not set
     */
    public @Nullable Double getRefreshFactor() {
      return this.refreshFactor;
    }

    /**
     * Sets the share of the trust mark's lifetime after which it is fetched again.
     *
     * @param refreshFactor the share, or {@code null} if not set
     */
    public void setRefreshFactor(final @Nullable Double refreshFactor) {
      this.refreshFactor = refreshFactor;
    }
  }

  /**
   * The publishing of an entity's Entity Configuration.
   */
  public static class Publishing implements ValidatableProperties {

    /**
     * Whether the Entity Configuration is published.
     */
    private boolean enabled;

    /**
     * The request path, if it is not the one given by the entity identifier, for example behind a reverse proxy.
     */
    private @Nullable String path;

    /**
     * How the Cache-Control header is set for this entity, overriding oidf.publishing.cache-control.
     */
    private @Nullable CacheControlType cacheControl;

    /**
     * The max-age for cache-control max-age.
     */
    private @Nullable Duration maxAge;

    /**
     * Checks the settings: a path that starts with /, and a max-age for cache-control max-age.
     *
     * @param property the full property that holds this object
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      if (this.path != null && !this.path.startsWith("/")) {
        throw new IllegalArgumentException("%s.path must start with /".formatted(property));
      }
      if (this.cacheControl == CacheControlType.MAX_AGE && this.maxAge == null) {
        throw new IllegalArgumentException("%s.max-age is required with cache-control max-age".formatted(property));
      }
    }

    /**
     * Tells whether the Entity Configuration is published.
     *
     * @return whether it is published
     */
    public boolean isEnabled() {
      return this.enabled;
    }

    /**
     * Sets whether the Entity Configuration is published.
     *
     * @param enabled whether it is published
     */
    public void setEnabled(final boolean enabled) {
      this.enabled = enabled;
    }

    /**
     * Gets the request path.
     *
     * @return the path, or {@code null} for the one given by the entity identifier
     */
    public @Nullable String getPath() {
      return this.path;
    }

    /**
     * Sets the request path.
     *
     * @param path the path, or {@code null} for the one given by the entity identifier
     */
    public void setPath(final @Nullable String path) {
      this.path = path;
    }

    /**
     * Gets how the Cache-Control header is set for this entity.
     *
     * @return the setting, or {@code null} for the one of oidf.publishing
     */
    public @Nullable CacheControlType getCacheControl() {
      return this.cacheControl;
    }

    /**
     * Sets how the Cache-Control header is set for this entity.
     *
     * @param cacheControl the setting, or {@code null} for the one of oidf.publishing
     */
    public void setCacheControl(final @Nullable CacheControlType cacheControl) {
      this.cacheControl = cacheControl;
    }

    /**
     * Gets the max-age.
     *
     * @return the max-age, or {@code null} if not set
     */
    public @Nullable Duration getMaxAge() {
      return this.maxAge;
    }

    /**
     * Sets the max-age.
     *
     * @param maxAge the max-age
     */
    public void setMaxAge(final @Nullable Duration maxAge) {
      this.maxAge = maxAge;
    }
  }

  /**
   * Checks that a value is given.
   *
   * @param value the value
   * @param property the property, for the message
   * @throws IllegalArgumentException if the value is not given
   */
  private static void requireText(final @Nullable String value, final @NonNull String property)
      throws IllegalArgumentException {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("%s is required".formatted(property));
    }
  }

}
