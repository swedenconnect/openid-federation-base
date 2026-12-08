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

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfCoreAutoConfiguration;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.OidfTrustAutoConfiguration;

/**
 * Auto-configuration of the application's own entities in {@code oidf.entity} or {@code oidf.entities}: for each, a
 * {@link se.swedenconnect.oidf.base.spring.autoconfigure.FederationEntity} bean with its keys, its Entity Configuration
 * template, and, as configured, its authenticating federation client and its Entity Configuration provider. See
 * {@link EntityRegistrar} for the beans.
 *
 * @author Martin Lindström
 */
@AutoConfiguration(after = { OidfCoreAutoConfiguration.class, OidfTrustAutoConfiguration.class }, afterName = {
    "se.swedenconnect.security.credential.spring.autoconfigure.SpringCredentialBundlesAutoConfiguration",
    "se.swedenconnect.security.credential.spring.autoconfigure.ConvertersAutoConfiguration" })
public class OidfEntityAutoConfiguration {

  /** The prefix of the names of the beans of the entities, followed by the name of the entity. */
  public static final String ENTITY_BEAN_PREFIX = "oidf.entities.";

  /**
   * Registers the beans of the entities.
   *
   * @param environment the environment
   * @return the registrar
   */
  @Bean
  static EntityRegistrar oidfEntityRegistrar(final Environment environment) {
    return new EntityRegistrar(environment);
  }

}
