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
package se.swedenconnect.oidf.base.event;

import org.jspecify.annotations.NonNull;

import java.time.Instant;
import java.util.Objects;

/**
 * Published by a cache store that finds an entry it cannot read, for example one written in an older format, and
 * removes it.
 *
 * @author Martin Lindström
 */
public class CacheEntryUnreadableEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_cache_entry_unreadable";

  /** The key of the entry. */
  private final String key;

  /** Why the entry cannot be read. */
  private final String reason;

  /**
   * Constructor.
   *
   * @param time when the entry was found
   * @param key the key of the entry, as stored
   * @param reason why the entry cannot be read
   */
  public CacheEntryUnreadableEvent(final @NonNull Instant time, final @NonNull String key,
      final @NonNull String reason) {
    super(time);
    this.key = Objects.requireNonNull(key, "key must not be null");
    this.reason = Objects.requireNonNull(reason, "reason must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the key of the entry, as stored.
   *
   * @return the key
   */
  public @NonNull String getKey() {
    return this.key;
  }

  /**
   * Gets why the entry cannot be read.
   *
   * @return the reason
   */
  public @NonNull String getReason() {
    return this.reason;
  }

}
