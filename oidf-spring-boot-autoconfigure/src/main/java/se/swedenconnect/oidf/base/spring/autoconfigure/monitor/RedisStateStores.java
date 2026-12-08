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
package se.swedenconnect.oidf.base.spring.autoconfigure.monitor;

import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import se.swedenconnect.oidf.base.monitor.FederationServiceStateStore;
import se.swedenconnect.oidf.base.spring.monitor.RedisFederationServiceStateStore;

/**
 * Creates the store of the service states in Redis. It is a class of its own, so that the auto-configuration does not
 * need Spring Data Redis on the class path unless the store is used.
 *
 * @author Martin Lindström
 */
final class RedisStateStores {

  // Hidden
  private RedisStateStores() {
  }

  /**
   * Creates the store in Redis.
   *
   * @param beanFactory the bean factory, for the Redis template
   * @param properties the monitor settings
   * @return the store
   * @throws IllegalStateException if there is not exactly one {@code StringRedisTemplate} bean
   */
  static @NonNull FederationServiceStateStore create(final @NonNull ListableBeanFactory beanFactory,
      final @NonNull MonitorProperties properties) throws IllegalStateException {
    final StringRedisTemplate template = beanFactory.getBeanProvider(StringRedisTemplate.class).getIfUnique();
    if (template == null) {
      throw new IllegalStateException("%s.store is redis, but there is no single StringRedisTemplate bean"
          .formatted(MonitorProperties.PROPERTY));
    }
    return new RedisFederationServiceStateStore(template, properties.getRedisKeyPrefix(),
        properties.getTimeToLive());
  }

}
