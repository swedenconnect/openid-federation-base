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
 * The base class of the events of the federation libraries. Each event class has a constant {@code NAME} with the
 * unique name of its event type, for example {@code federation_peer_added}, which {@link #getName()} gives.
 *
 * @author Martin Lindström
 */
public abstract class FederationEvent {

  /** When the event happened. */
  private final Instant time;

  /**
   * Constructor.
   *
   * @param time when the event happened
   */
  protected FederationEvent(final @NonNull Instant time) {
    this.time = Objects.requireNonNull(time, "time must not be null");
  }

  /**
   * Gets the unique name of the event type.
   *
   * @return the name
   */
  public abstract @NonNull String getName();

  /**
   * Gets when the event happened.
   *
   * @return the time
   */
  public @NonNull Instant getTime() {
    return this.time;
  }

  /**
   * Gives the name and the time of the event.
   */
  @Override
  public @NonNull String toString() {
    return "%s[%s]".formatted(this.getName(), this.time);
  }

}
