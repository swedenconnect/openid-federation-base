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
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;

import java.time.Duration;

/**
 * The monitor of the federation services that the application calls, under {@code oidf.monitor}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class MonitorProperties {

  /** The property that holds these settings. */
  public static final String PROPERTY = OidfConfigurationProperties.PREFIX + ".monitor";

  /**
   * Whether the outcome of each call to a federation service is recorded, for the health indicator.
   */
  private boolean enabled = true;

  /**
   * The store of the states of the services.
   */
  private @NonNull StoreType store = StoreType.MEMORY;

  /**
   * The prefix of the Redis keys, for the store redis.
   */
  private @NonNull String redisKeyPrefix = "oidf:services:";

  /**
   * How long the state of a service that is no longer called is kept, for the store redis.
   */
  private @NonNull Duration timeToLive = Duration.ofDays(7);

  /**
   * The kinds of store.
   */
  public enum StoreType {

    /** A store in memory, for one instance of the application. */
    MEMORY,

    /** A store in Redis, shared by the instances of the application. */
    REDIS,

    /** The application's own {@code FederationServiceStateStore} bean. */
    OTHER
  }

  /**
   * Tells whether the calls are recorded.
   *
   * @return whether the calls are recorded
   */
  public boolean isEnabled() {
    return this.enabled;
  }

  /**
   * Sets whether the calls are recorded.
   *
   * @param enabled whether the calls are recorded
   */
  public void setEnabled(final boolean enabled) {
    this.enabled = enabled;
  }

  /**
   * Gets the store.
   *
   * @return the store
   */
  public @NonNull StoreType getStore() {
    return this.store;
  }

  /**
   * Sets the store.
   *
   * @param store the store
   */
  public void setStore(final @NonNull StoreType store) {
    this.store = store;
  }

  /**
   * Gets the prefix of the Redis keys.
   *
   * @return the prefix
   */
  public @NonNull String getRedisKeyPrefix() {
    return this.redisKeyPrefix;
  }

  /**
   * Sets the prefix of the Redis keys.
   *
   * @param redisKeyPrefix the prefix
   */
  public void setRedisKeyPrefix(final @NonNull String redisKeyPrefix) {
    this.redisKeyPrefix = redisKeyPrefix;
  }

  /**
   * Gets how long the state of a service is kept in Redis.
   *
   * @return the time
   */
  public @NonNull Duration getTimeToLive() {
    return this.timeToLive;
  }

  /**
   * Sets how long the state of a service is kept in Redis.
   *
   * @param timeToLive the time
   */
  public void setTimeToLive(final @NonNull Duration timeToLive) {
    this.timeToLive = timeToLive;
  }

}
