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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import org.springframework.boot.actuate.audit.AuditEvent;
import org.springframework.boot.actuate.audit.AuditEventRepository;
import org.springframework.boot.actuate.autoconfigure.audit.AuditAutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.event.EntityConfigurationSigningFailedEvent;
import se.swedenconnect.oidf.base.spring.audit.EntityConfigurationIssuedEventTransformer;
import se.swedenconnect.oidf.base.spring.audit.FederationAuditTypes;
import se.swedenconnect.oidf.base.spring.audit.FederationErrorEventTransformer;
import se.swedenconnect.oidf.base.spring.audit.FederationPeerEventTransformer;
import se.swedenconnect.oidf.base.spring.event.FederationApplicationEvent;
import se.swedenconnect.spring.audit.autoconfigure.AuditRepositoryAutoConfiguration;
import se.swedenconnect.spring.audit.autoconfigure.AuditSupportAutoConfiguration;
import se.swedenconnect.spring.audit.transform.EventTransformer;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link OidfAuditAutoConfiguration}.
 *
 * @author Martin Lindström
 */
class OidfAuditAutoConfigurationTest {

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withConfiguration(AutoConfigurations.of(OidfAuditAutoConfiguration.class));

  @Test
  void transformersAreRegistered() {
    this.runner.run(context -> assertThat(context).hasNotFailed()
        .hasSingleBean(FederationPeerEventTransformer.class)
        .hasSingleBean(EntityConfigurationIssuedEventTransformer.class)
        .hasSingleBean(FederationErrorEventTransformer.class));
  }

  @Test
  void turnedOff() {
    this.runner.withPropertyValues("oidf.audit.enabled=false")
        .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(EventTransformer.class));
    this.runner.withClassLoader(new FilteredClassLoader(EventTransformer.class))
        .run(context -> assertThat(context).hasNotFailed()
            .doesNotHaveBean(OidfAuditAutoConfiguration.class));
  }

  @Test
  void ownTransformerReplacesTheDefault() {
    final FederationErrorEventTransformer own = new FederationErrorEventTransformer();
    this.runner.withBean(FederationErrorEventTransformer.class, () -> own)
        .run(context -> assertThat(context.getBean(FederationErrorEventTransformer.class)).isSameAs(own));
  }

  @Test
  void federationEventIsAudited() {
    this.runner.withConfiguration(AutoConfigurations.of(AuditSupportAutoConfiguration.class,
            AuditRepositoryAutoConfiguration.class, AuditAutoConfiguration.class))
        .withPropertyValues("spring.application.name=test", "audit.repository.in-memory.capacity=10")
        .run(context -> {
          assertThat(context).hasNotFailed();
          context.publishEvent(new FederationApplicationEvent<>(new EntityConfigurationSigningFailedEvent(
              Instant.now(), new EntityID("https://op.example.com"), "No active key", ErrorCodes.SIGNING_FAILED,
              false)));
          final List<AuditEvent> events = context.getBean(AuditEventRepository.class)
              .find(null, null, FederationAuditTypes.ERROR.type());
          assertThat(events).singleElement()
              .satisfies(e -> assertThat(e.getData()).containsKeys("error", "entity_configuration"));
        });
  }

}
