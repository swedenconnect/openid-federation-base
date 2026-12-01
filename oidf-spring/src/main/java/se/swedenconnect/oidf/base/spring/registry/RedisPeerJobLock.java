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
package se.swedenconnect.oidf.base.spring.registry;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;
import se.swedenconnect.oidf.base.trust.registry.PeerJobLock;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * A {@link PeerJobLock} on Spring Data Redis, shared by the nodes that use the same Redis. A lock is a key that holds
 * a random token of its holder, set only if it does not exist, with the lease time as its time to live. Extending and
 * releasing check the token, so that a node never extends or releases a lock that another node has taken over.
 *
 * @author Martin Lindström
 */
public class RedisPeerJobLock implements PeerJobLock {

  /** Extends the lease if the token matches. */
  private static final RedisScript<Long> EXTEND = new DefaultRedisScript<>(
      "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end",
      Long.class);

  /** Deletes the key if the token matches. */
  private static final RedisScript<Long> RELEASE = new DefaultRedisScript<>(
      "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
      Long.class);

  /** The Redis template. */
  private final StringRedisTemplate template;

  /** The prefix of the keys of the locks. */
  private final String keyPrefix;

  /**
   * Constructor.
   *
   * @param template the Redis template
   * @param keyPrefix the prefix of the keys of the locks
   */
  public RedisPeerJobLock(final @NonNull StringRedisTemplate template, final @NonNull String keyPrefix) {
    this.template = Objects.requireNonNull(template, "template must not be null");
    this.keyPrefix = Objects.requireNonNull(keyPrefix, "keyPrefix must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @Nullable Lease tryAcquire(final @NonNull String job, final @NonNull Duration leaseTime) {
    Objects.requireNonNull(job, "job must not be null");
    Objects.requireNonNull(leaseTime, "leaseTime must not be null");
    final String key = this.keyPrefix + job;
    final String token = UUID.randomUUID().toString();
    final Boolean acquired = this.template.opsForValue().setIfAbsent(key, token, leaseTime);
    return Boolean.TRUE.equals(acquired) ? new RedisLease(key, token, leaseTime) : null;
  }

  /**
   * A lease on a Redis lock.
   */
  private final class RedisLease implements Lease {

    /** The key of the lock. */
    private final String key;

    /** The token of the holder. */
    private final String token;

    /** The lease time. */
    private final Duration leaseTime;

    /**
     * Constructor.
     *
     * @param key the key of the lock
     * @param token the token of the holder
     * @param leaseTime the lease time
     */
    private RedisLease(final @NonNull String key, final @NonNull String token, final @NonNull Duration leaseTime) {
      this.key = key;
      this.token = token;
      this.leaseTime = leaseTime;
    }

    /** {@inheritDoc} */
    @Override
    public boolean extend() {
      final Long result = RedisPeerJobLock.this.template.execute(EXTEND, List.of(this.key), this.token,
          String.valueOf(this.leaseTime.toMillis()));
      return result != null && result == 1L;
    }

    /** {@inheritDoc} */
    @Override
    public void close() {
      RedisPeerJobLock.this.template.execute(RELEASE, List.of(this.key), this.token);
    }
  }

}
