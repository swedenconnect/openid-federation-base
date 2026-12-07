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
package se.swedenconnect.oidf.base.spring.autoconfigure.core;

import org.jspecify.annotations.NonNull;
import org.springframework.boot.autoconfigure.condition.ConditionMessage;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfClientProperties.StoreType;

import java.util.Map;
import java.util.Objects;

/**
 * The condition of {@link ConditionalOnCacheStore}.
 *
 * @author Martin Lindström
 */
class OnCacheStoreCondition extends SpringBootCondition {

  /** The property that selects the cache store. */
  static final String PROPERTY = OidfClientProperties.PREFIX + ".cache.store";

  /** {@inheritDoc} */
  @Override
  public @NonNull ConditionOutcome getMatchOutcome(final @NonNull ConditionContext context,
      final @NonNull AnnotatedTypeMetadata metadata) {
    final Map<String, Object> attributes =
        Objects.requireNonNull(metadata.getAnnotationAttributes(ConditionalOnCacheStore.class.getName()));
    final StoreType required = (StoreType) attributes.get("value");
    final StoreType configured = Binder.get(context.getEnvironment())
        .bind(PROPERTY, StoreType.class)
        .orElse(StoreType.MEMORY);
    final ConditionMessage.Builder message = ConditionMessage.forCondition(ConditionalOnCacheStore.class, required);
    return configured == required
        ? ConditionOutcome.match(message.because(PROPERTY + " is " + configured))
        : ConditionOutcome.noMatch(message.because(PROPERTY + " is " + configured));
  }

}
