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

import org.springframework.context.annotation.Conditional;
import se.swedenconnect.oidf.base.spring.autoconfigure.core.OidfClientProperties.StoreType;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Matches when {@code oidf.client.cache.store} selects the given kind of cache store. The property is bound to
 * {@link StoreType} as the properties are, so every spelling that binds, for example {@code spring-cache} and
 * {@code SPRING_CACHE}, selects the same store. Without the property, the store is {@link StoreType#MEMORY}.
 *
 * @author Martin Lindström
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ ElementType.TYPE, ElementType.METHOD })
@Documented
@Conditional(OnCacheStoreCondition.class)
@interface ConditionalOnCacheStore {

  /**
   * The kind of cache store that the condition matches.
   *
   * @return the kind of cache store
   */
  StoreType value();

}
