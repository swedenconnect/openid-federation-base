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
package se.swedenconnect.oidf.base.spring.autoconfigure.trust;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkFetchPolicy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The trust contexts and the resolution settings, under {@code oidf.trust}.
 *
 * @author Martin Lindström
 */
@ConfigurationProperties(OidfTrustProperties.PREFIX)
public class OidfTrustProperties implements InitializingBean {

  /** The prefix of the properties. */
  public static final String PREFIX = "oidf.trust";

  /**
   * The trust contexts by name. Each context has the entities that are trusted directly, typically Trust Anchors.
   */
  private @NonNull Map<String, TrustContext> contexts = new LinkedHashMap<>();

  /**
   * The settings for resolving entities.
   */
  @NestedConfigurationProperty
  private @NonNull Resolution resolution = new Resolution();

  /**
   * Checks the settings: each trust context has trusted entities with valid entity identifiers and keys, and each
   * trust mark entry has a type and valid issuers.
   *
   * @throws IllegalArgumentException if the settings are not valid
   */
  @Override
  public void afterPropertiesSet() {
    this.contexts.forEach((name, context) -> {
      final String property = "%s.contexts.%s.trusted-entities".formatted(PREFIX, name);
      if (context.getTrustedEntities().isEmpty()) {
        throw new IllegalArgumentException("%s must not be empty".formatted(property));
      }
      for (int i = 0; i < context.getTrustedEntities().size(); i++) {
        context.getTrustedEntities().get(i).validate("%s[%d]".formatted(property, i), true);
      }
    });
    final String resolutionProperty = PREFIX + ".resolution";
    for (int i = 0; i < this.resolution.getTrustMarkFetch().size(); i++) {
      final TrustMarkFetch fetch = this.resolution.getTrustMarkFetch().get(i);
      final String property = "%s.trust-mark-fetch[%d]".formatted(resolutionProperty, i);
      validateType(fetch.getType(), property);
      if (fetch.getIssuer() != null) {
        TrustedEntityProperties.validateEntityId(fetch.getIssuer(), property + ".issuer");
      }
    }
    for (int i = 0; i < this.resolution.getAdditionalTrustMarkIssuers().size(); i++) {
      final TrustMarkIssuers issuers = this.resolution.getAdditionalTrustMarkIssuers().get(i);
      final String property = "%s.additional-trust-mark-issuers[%d]".formatted(resolutionProperty, i);
      validateType(issuers.getType(), property);
      for (int j = 0; j < issuers.getIssuers().size(); j++) {
        TrustedEntityProperties.validateEntityId(issuers.getIssuers().get(j),
            "%s.issuers[%d]".formatted(property, j));
      }
    }
  }

  /**
   * Checks that a trust mark type is given.
   *
   * @param type the type
   * @param property the property that holds the type's entry, for the message
   * @throws IllegalArgumentException if the type is not given
   */
  private static void validateType(final @Nullable String type, final @NonNull String property) {
    if (type == null || type.isBlank()) {
      throw new IllegalArgumentException("%s.type is required".formatted(property));
    }
  }

  /**
   * Gets the trust contexts by name.
   *
   * @return the trust contexts
   */
  public @NonNull Map<String, TrustContext> getContexts() {
    return this.contexts;
  }

  /**
   * Sets the trust contexts by name.
   *
   * @param contexts the trust contexts
   */
  public void setContexts(final @NonNull Map<String, TrustContext> contexts) {
    this.contexts = contexts;
  }

  /**
   * Gets the settings for resolving entities.
   *
   * @return the settings
   */
  public @NonNull Resolution getResolution() {
    return this.resolution;
  }

  /**
   * Sets the settings for resolving entities.
   *
   * @param resolution the settings
   */
  public void setResolution(final @NonNull Resolution resolution) {
    this.resolution = resolution;
  }

  /**
   * A trust context: the entities that are trusted directly.
   */
  public static class TrustContext {

    /**
     * Whether the context is the primary EntityTrust bean. Required as true on one context when there are several.
     */
    private boolean primary;

    /**
     * The entities that are trusted directly, typically Trust Anchors.
     */
    private @NonNull List<TrustedEntityProperties> trustedEntities = new ArrayList<>();

    /**
     * Tells whether the context is the primary bean.
     *
     * @return whether the context is primary
     */
    public boolean isPrimary() {
      return this.primary;
    }

    /**
     * Sets whether the context is the primary bean.
     *
     * @param primary whether the context is primary
     */
    public void setPrimary(final boolean primary) {
      this.primary = primary;
    }

    /**
     * Gets the entities that are trusted directly.
     *
     * @return the trusted entities
     */
    public @NonNull List<TrustedEntityProperties> getTrustedEntities() {
      return this.trustedEntities;
    }

    /**
     * Sets the entities that are trusted directly.
     *
     * @param trustedEntities the trusted entities
     */
    public void setTrustedEntities(final @NonNull List<TrustedEntityProperties> trustedEntities) {
      this.trustedEntities = trustedEntities;
    }
  }

  /**
   * The settings for resolving entities.
   */
  public static class Resolution {

    /**
     * The maximum number of Intermediates between the subject and the Trust Anchor. The default is no limit.
     */
    private @Nullable Integer maxPathLength;

    /**
     * The maximum number of calls to the federation client in one trust chain build. The default is 1000.
     */
    private @Nullable Integer maxRequests;

    /**
     * When the status of a trust mark is checked.
     */
    @NestedConfigurationProperty
    private @NonNull TrustMarkStatus trustMarkStatus = new TrustMarkStatus();

    /**
     * The trust marks that are fetched from their issuers when an entity is resolved.
     */
    private @NonNull List<TrustMarkFetch> trustMarkFetch = new ArrayList<>();

    /**
     * Trust mark issuers accepted in addition to those that the Trust Anchor lists, per trust mark type.
     */
    private @NonNull List<TrustMarkIssuers> additionalTrustMarkIssuers = new ArrayList<>();

    /**
     * Gets the maximum path length.
     *
     * @return the maximum path length, or {@code null} for the default
     */
    public @Nullable Integer getMaxPathLength() {
      return this.maxPathLength;
    }

    /**
     * Sets the maximum path length.
     *
     * @param maxPathLength the maximum path length, or {@code null} for the default
     */
    public void setMaxPathLength(final @Nullable Integer maxPathLength) {
      this.maxPathLength = maxPathLength;
    }

    /**
     * Gets the maximum number of calls in one trust chain build.
     *
     * @return the maximum number, or {@code null} for the default
     */
    public @Nullable Integer getMaxRequests() {
      return this.maxRequests;
    }

    /**
     * Sets the maximum number of calls in one trust chain build.
     *
     * @param maxRequests the maximum number, or {@code null} for the default
     */
    public void setMaxRequests(final @Nullable Integer maxRequests) {
      this.maxRequests = maxRequests;
    }

    /**
     * Gets when the status of a trust mark is checked.
     *
     * @return the settings
     */
    public @NonNull TrustMarkStatus getTrustMarkStatus() {
      return this.trustMarkStatus;
    }

    /**
     * Sets when the status of a trust mark is checked.
     *
     * @param trustMarkStatus the settings
     */
    public void setTrustMarkStatus(final @NonNull TrustMarkStatus trustMarkStatus) {
      this.trustMarkStatus = trustMarkStatus;
    }

    /**
     * Gets the trust marks that are fetched from their issuers.
     *
     * @return the trust marks to fetch
     */
    public @NonNull List<TrustMarkFetch> getTrustMarkFetch() {
      return this.trustMarkFetch;
    }

    /**
     * Sets the trust marks that are fetched from their issuers.
     *
     * @param trustMarkFetch the trust marks to fetch
     */
    public void setTrustMarkFetch(final @NonNull List<TrustMarkFetch> trustMarkFetch) {
      this.trustMarkFetch = trustMarkFetch;
    }

    /**
     * Gets the additional trust mark issuers.
     *
     * @return the additional issuers per trust mark type
     */
    public @NonNull List<TrustMarkIssuers> getAdditionalTrustMarkIssuers() {
      return this.additionalTrustMarkIssuers;
    }

    /**
     * Sets the additional trust mark issuers.
     *
     * @param additionalTrustMarkIssuers the additional issuers per trust mark type
     */
    public void setAdditionalTrustMarkIssuers(final @NonNull List<TrustMarkIssuers> additionalTrustMarkIssuers) {
      this.additionalTrustMarkIssuers = additionalTrustMarkIssuers;
    }
  }

  /**
   * When the status of a trust mark is checked at its issuer.
   */
  public static class TrustMarkStatus {

    /**
     * Trust marks that live at least this long, or have no exp, get their status checked. The default is 7 days.
     */
    private @Nullable Duration lifetimeLimit;

    /**
     * How old a checked status may be. The default is 1 day.
     */
    private @Nullable Duration maxStatusAge;

    /**
     * Gets the lifetime from which the status is checked.
     *
     * @return the lifetime, or {@code null} for the default
     */
    public @Nullable Duration getLifetimeLimit() {
      return this.lifetimeLimit;
    }

    /**
     * Sets the lifetime from which the status is checked.
     *
     * @param lifetimeLimit the lifetime, or {@code null} for the default
     */
    public void setLifetimeLimit(final @Nullable Duration lifetimeLimit) {
      this.lifetimeLimit = lifetimeLimit;
    }

    /**
     * Gets how old a checked status may be.
     *
     * @return the age, or {@code null} for the default
     */
    public @Nullable Duration getMaxStatusAge() {
      return this.maxStatusAge;
    }

    /**
     * Sets how old a checked status may be.
     *
     * @param maxStatusAge the age, or {@code null} for the default
     */
    public void setMaxStatusAge(final @Nullable Duration maxStatusAge) {
      this.maxStatusAge = maxStatusAge;
    }
  }

  /**
   * A trust mark that is fetched from its issuer when an entity is resolved.
   */
  public static class TrustMarkFetch {

    /**
     * The trust mark type.
     */
    private @Nullable String type;

    /**
     * The issuer to ask. Without it, the issuers that the Trust Anchor lists for the type are asked.
     */
    private @Nullable String issuer;

    /**
     * What is done when the entity presents a valid trust mark of the type: keep it, or renew it from the issuer. The
     * default is keep.
     */
    private TrustMarkFetchPolicy.@Nullable WhenPresented whenPresented;

    /**
     * Gets the trust mark type.
     *
     * @return the trust mark type, or {@code null} if not set
     */
    public @Nullable String getType() {
      return this.type;
    }

    /**
     * Sets the trust mark type.
     *
     * @param type the trust mark type
     */
    public void setType(final @Nullable String type) {
      this.type = type;
    }

    /**
     * Gets the issuer to ask.
     *
     * @return the issuer, or {@code null} for the issuers that the Trust Anchor lists
     */
    public @Nullable String getIssuer() {
      return this.issuer;
    }

    /**
     * Sets the issuer to ask.
     *
     * @param issuer the issuer, or {@code null} for the issuers that the Trust Anchor lists
     */
    public void setIssuer(final @Nullable String issuer) {
      this.issuer = issuer;
    }

    /**
     * Gets what is done when the entity presents a valid trust mark of the type.
     *
     * @return what is done, or {@code null} for the default
     */
    public TrustMarkFetchPolicy.@Nullable WhenPresented getWhenPresented() {
      return this.whenPresented;
    }

    /**
     * Sets what is done when the entity presents a valid trust mark of the type.
     *
     * @param whenPresented what is done, or {@code null} for the default
     */
    public void setWhenPresented(final TrustMarkFetchPolicy.@Nullable WhenPresented whenPresented) {
      this.whenPresented = whenPresented;
    }
  }

  /**
   * The issuers of one trust mark type.
   */
  public static class TrustMarkIssuers {

    /**
     * The trust mark type.
     */
    private @Nullable String type;

    /**
     * The entity identifiers of the issuers.
     */
    private @NonNull List<String> issuers = new ArrayList<>();

    /**
     * Gets the trust mark type.
     *
     * @return the trust mark type, or {@code null} if not set
     */
    public @Nullable String getType() {
      return this.type;
    }

    /**
     * Sets the trust mark type.
     *
     * @param type the trust mark type
     */
    public void setType(final @Nullable String type) {
      this.type = type;
    }

    /**
     * Gets the issuers.
     *
     * @return the entity identifiers of the issuers
     */
    public @NonNull List<String> getIssuers() {
      return this.issuers;
    }

    /**
     * Sets the issuers.
     *
     * @param issuers the entity identifiers of the issuers
     */
    public void setIssuers(final @NonNull List<String> issuers) {
      this.issuers = issuers;
    }
  }

}
