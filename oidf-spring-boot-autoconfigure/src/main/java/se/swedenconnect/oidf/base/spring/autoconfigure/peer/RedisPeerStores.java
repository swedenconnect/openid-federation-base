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
package se.swedenconnect.oidf.base.spring.autoconfigure.peer;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.spring.peer.RedisPeerStore;
import se.swedenconnect.oidf.base.trust.peer.PeerDataCodec;
import se.swedenconnect.oidf.base.trust.peer.store.PeerStore;

/**
 * Creates a peer store in Redis. It is a class of its own, so that the auto-configuration does not need Spring Data
 * Redis on the class path unless the store is used.
 *
 * @author Martin Lindström
 */
final class RedisPeerStores {

  // Hidden
  private RedisPeerStores() {
  }

  /**
   * Creates a peer store in Redis.
   *
   * @param beanFactory the bean factory, for the Redis template
   * @param keyPrefix the prefix of the keys
   * @param codec the codec of the application's data, or {@code null}
   * @param clockSettings the clock settings
   * @param property the property that selects the store, for the message
   * @return the store
   * @throws IllegalStateException if there is not exactly one {@code StringRedisTemplate} bean
   */
  static @NonNull PeerStore create(final @NonNull ListableBeanFactory beanFactory, final @NonNull String keyPrefix,
      final @Nullable PeerDataCodec codec, final @NonNull ClockSettings clockSettings, final @NonNull String property)
      throws IllegalStateException {
    final StringRedisTemplate template = beanFactory.getBeanProvider(StringRedisTemplate.class).getIfUnique();
    if (template == null) {
      throw new IllegalStateException("%s is redis, but there is no single StringRedisTemplate bean"
          .formatted(property));
    }
    return new RedisPeerStore(template, keyPrefix, codec, null, clockSettings);
  }

}
