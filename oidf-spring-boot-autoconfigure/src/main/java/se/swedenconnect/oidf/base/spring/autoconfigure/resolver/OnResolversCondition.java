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
package se.swedenconnect.oidf.base.spring.autoconfigure.resolver;

import org.jspecify.annotations.NonNull;
import org.springframework.boot.autoconfigure.condition.ConditionMessage;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.ResolvableType;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.List;
import java.util.Map;

/**
 * Matches when at least one federation resolver is configured in {@code oidf.resolver.resolvers}, whatever settings
 * it has, so that a resolver with missing settings is reported by the checks of the properties instead of being
 * ignored.
 *
 * @author Martin Lindström
 */
class OnResolversCondition extends SpringBootCondition {

  /** The property that holds the resolvers. */
  private static final String PROPERTY = OidfResolverProperties.PREFIX + ".resolvers";

  /** {@inheritDoc} */
  @Override
  public @NonNull ConditionOutcome getMatchOutcome(final @NonNull ConditionContext context,
      final @NonNull AnnotatedTypeMetadata metadata) {
    final int count = Binder.get(context.getEnvironment())
        .bind(PROPERTY, Bindable.<List<Map<String, Object>>>of(
            ResolvableType.forClassWithGenerics(List.class, ResolvableType.forClassWithGenerics(Map.class, String.class,
                Object.class))))
        .map(List::size)
        .orElse(0);
    final ConditionMessage.Builder message = ConditionMessage.forCondition("OidfResolvers");
    return count > 0
        ? ConditionOutcome.match(message.because("%d resolver(s) in %s".formatted(count, PROPERTY)))
        : ConditionOutcome.noMatch(message.because("no resolvers in " + PROPERTY));
  }

}
