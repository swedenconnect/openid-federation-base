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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.client.FederationClient;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.trust.resolution.EntityResolver;
import se.swedenconnect.oidf.base.trust.trustmark.FederationTrustMarkIssuerPolicy;
import se.swedenconnect.oidf.base.trust.trustmark.LifetimeTrustMarkStatusPolicy;
import se.swedenconnect.oidf.base.trust.trustmark.TrustMarkFetchPolicy;
import se.swedenconnect.oidf.base.trust.validation.TrustChainValidator;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Auto-configuration of the trust contexts in {@code oidf.trust.contexts}, each an {@code EntityTrust} bean, and of
 * the trust chain validator and the entity resolver with the settings in {@code oidf.trust.resolution}.
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = OidfCoreAutoConfiguration.class)
@EnableConfigurationProperties(OidfTrustProperties.class)
public class OidfTrustAutoConfiguration {

  /** The prefix of the names of the trust context beans, followed by the name of the context. */
  public static final String CONTEXT_BEAN_PREFIX = "oidf.trust.contexts.";

  /** The property that holds the resolution settings. */
  private static final String RESOLUTION = OidfTrustProperties.PREFIX + ".resolution";

  /**
   * Registers the trust context beans.
   *
   * @param environment the environment
   * @return the registrar
   */
  @Bean
  static TrustContextRegistrar oidfTrustContextRegistrar(final Environment environment) {
    return new TrustContextRegistrar(environment);
  }

  /**
   * Creates the trust chain validator with the default steps.
   *
   * @param listeners the listeners
   * @param clockSettings the clock settings
   * @return the validator
   */
  @Bean
  @ConditionalOnMissingBean
  TrustChainValidator oidfTrustChainValidator(final FederationListeners listeners,
      final ClockSettings clockSettings) {
    return new TrustChainValidator(TrustChainValidator.defaultSteps(), listeners, clockSettings);
  }

  /**
   * Creates the entity resolver with the settings in {@code oidf.trust.resolution}.
   *
   * @param properties the trust properties
   * @param client the federation client
   * @param validator the trust chain validator
   * @param listeners the listeners
   * @param clockSettings the clock settings
   * @return the entity resolver
   * @throws IllegalStateException if the settings cannot be used
   */
  @Bean
  @ConditionalOnMissingBean
  EntityResolver oidfEntityResolver(final OidfTrustProperties properties, final FederationClient client,
      final TrustChainValidator validator, final FederationListeners listeners, final ClockSettings clockSettings) {
    final OidfTrustProperties.Resolution resolution = properties.getResolution();
    try {
      return new EntityResolver(client, validator, issuerPolicy(resolution), statusPolicy(resolution),
          fetchPolicy(resolution), listeners, resolution.getMaxPathLength(), resolution.getMaxRequests(),
          clockSettings);
    }
    catch (final IllegalArgumentException e) {
      throw new IllegalStateException("%s: %s".formatted(RESOLUTION, e.getMessage()), e);
    }
  }

  /**
   * Creates the trust mark issuer policy, if additional issuers are given.
   *
   * @param resolution the resolution settings
   * @return the policy, or {@code null} for the default
   */
  private static @Nullable FederationTrustMarkIssuerPolicy issuerPolicy(
      final OidfTrustProperties.@NonNull Resolution resolution) {
    if (resolution.getAdditionalTrustMarkIssuers().isEmpty()) {
      return null;
    }
    final Map<String, List<EntityID>> issuers = new LinkedHashMap<>();
    for (int i = 0; i < resolution.getAdditionalTrustMarkIssuers().size(); i++) {
      final OidfTrustProperties.TrustMarkIssuers entry = resolution.getAdditionalTrustMarkIssuers().get(i);
      final String property = "%s.additional-trust-mark-issuers[%d]".formatted(RESOLUTION, i);
      final List<EntityID> entityIds =
          issuers.computeIfAbsent(Objects.requireNonNull(entry.getType()), t -> new ArrayList<>());
      for (int j = 0; j < entry.getIssuers().size(); j++) {
        entityIds.add(TrustedEntities.entityId(entry.getIssuers().get(j), "%s.issuers[%d]".formatted(property, j)));
      }
    }
    return new FederationTrustMarkIssuerPolicy(issuers);
  }

  /**
   * Creates the trust mark status policy, if any of its settings are given.
   *
   * @param resolution the resolution settings
   * @return the policy, or {@code null} for the default
   */
  private static @Nullable LifetimeTrustMarkStatusPolicy statusPolicy(
      final OidfTrustProperties.@NonNull Resolution resolution) {
    final OidfTrustProperties.TrustMarkStatus status = resolution.getTrustMarkStatus();
    return status.getLifetimeLimit() != null || status.getMaxStatusAge() != null
        ? new LifetimeTrustMarkStatusPolicy(status.getLifetimeLimit(), status.getMaxStatusAge())
        : null;
  }

  /**
   * Creates the trust mark fetch policy, if trust marks to fetch are given.
   *
   * @param resolution the resolution settings
   * @return the policy, or {@code null} for the default
   */
  private static @Nullable TrustMarkFetchPolicy fetchPolicy(
      final OidfTrustProperties.@NonNull Resolution resolution) {
    if (resolution.getTrustMarkFetch().isEmpty()) {
      return null;
    }
    final List<TrustMarkFetchPolicy.Entry> entries = new ArrayList<>();
    for (int i = 0; i < resolution.getTrustMarkFetch().size(); i++) {
      final OidfTrustProperties.TrustMarkFetch fetch = resolution.getTrustMarkFetch().get(i);
      final String property = "%s.trust-mark-fetch[%d]".formatted(RESOLUTION, i);
      final EntityID issuer = fetch.getIssuer() != null
          ? TrustedEntities.entityId(fetch.getIssuer(), property + ".issuer")
          : null;
      entries.add(
          new TrustMarkFetchPolicy.Entry(Objects.requireNonNull(fetch.getType()), issuer, fetch.getWhenPresented()));
    }
    return new TrustMarkFetchPolicy(entries);
  }

}
