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
package se.swedenconnect.oidf.base.spring.autoconfigure.audit;

import org.jspecify.annotations.NonNull;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import se.swedenconnect.oidf.base.spring.audit.EntityConfigurationIssuedEventTransformer;
import se.swedenconnect.oidf.base.spring.audit.FederationErrorEventTransformer;
import se.swedenconnect.oidf.base.spring.audit.FederationPeerEventTransformer;

/**
 * Auto-configuration of the transformers that turn federation events into audit events of spring-audit-support. It
 * is on when spring-audit-support is on the class path, unless {@code oidf.audit.enabled} is false. Each transformer
 * can be replaced by a bean of the application's own, and single audit types are turned off with
 * {@code audit.repository.exclude-events}.
 *
 * @author Martin Lindström
 */
@AutoConfiguration
@ConditionalOnClass(name = OidfAuditAutoConfiguration.AUDIT_CLASS)
@ConditionalOnBooleanProperty(name = AuditProperties.PROPERTY + ".enabled", matchIfMissing = true)
public class OidfAuditAutoConfiguration {

  /** A class of spring-audit-support. */
  static final String AUDIT_CLASS = "se.swedenconnect.spring.audit.transform.EventTransformer";

  /**
   * Creates the transformer of the events of the peer registries.
   *
   * @return the transformer
   */
  @Bean
  @ConditionalOnMissingBean
  @NonNull FederationPeerEventTransformer oidfPeerEventTransformer() {
    return new FederationPeerEventTransformer();
  }

  /**
   * Creates the transformer of the issued Entity Configurations.
   *
   * @return the transformer
   */
  @Bean
  @ConditionalOnMissingBean
  @NonNull EntityConfigurationIssuedEventTransformer oidfEntityConfigurationIssuedEventTransformer() {
    return new EntityConfigurationIssuedEventTransformer();
  }

  /**
   * Creates the transformer of the federation errors.
   *
   * @return the transformer
   */
  @Bean
  @ConditionalOnMissingBean
  @NonNull FederationErrorEventTransformer oidfErrorEventTransformer() {
    return new FederationErrorEventTransformer();
  }

}
