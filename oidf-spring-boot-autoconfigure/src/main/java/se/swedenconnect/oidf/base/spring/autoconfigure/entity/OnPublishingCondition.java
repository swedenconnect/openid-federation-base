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
import org.springframework.boot.autoconfigure.condition.ConditionMessage;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.PrimaryItems;

import java.util.List;

/**
 * Matches when at least one of the application's entities has {@code publishing.enabled: true}.
 *
 * @author Martin Lindström
 */
public class OnPublishingCondition extends SpringBootCondition {

  /** {@inheritDoc} */
  @Override
  public @NonNull ConditionOutcome getMatchOutcome(final @NonNull ConditionContext context,
      final @NonNull AnnotatedTypeMetadata metadata) {
    final Environment environment = context.getEnvironment();
    final String single = OidfConfigurationProperties.PREFIX + ".entity";
    final String multiple = OidfConfigurationProperties.PREFIX + ".entities";
    final List<String> publishing = PrimaryItems.names(environment, single).isEmpty()
        ? PrimaryItems.names(environment, multiple).stream()
            .filter(name -> PrimaryItems.flag(environment, multiple + "." + name + ".publishing.enabled"))
            .toList()
        : PrimaryItems.flag(environment, single + ".publishing.enabled")
            ? List.of(OidfConfigurationProperties.DEFAULT_ENTITY_NAME)
            : List.of();
    final ConditionMessage.Builder message = ConditionMessage.forCondition("OidfPublishing");
    return publishing.isEmpty()
        ? ConditionOutcome.noMatch(message.because("no entity has publishing enabled"))
        : ConditionOutcome.match(message.because("publishing is enabled for " + publishing));
  }

}
