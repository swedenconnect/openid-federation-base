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
package se.swedenconnect.oidf.base.trust.peer.store;

import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.trust.peer.PeerRecord;

/**
 * The outcome of an atomic change of a peer record in a {@link PeerStore}: the record it replaced and the new record.
 * Only the change that is stored gives its outcome, so a change made on one node of a deployment is seen once.
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public final class PeerUpdate<D> {

  /** The record that was replaced, or {@code null}. */
  private final @Nullable PeerRecord<D> previous;

  /** The new record, or {@code null}. */
  private final @Nullable PeerRecord<D> current;

  /**
   * Constructor.
   *
   * @param previous the record that was replaced, as it was stored, also when its removal time had passed, or
   *     {@code null} if there was none
   * @param current the new record, or {@code null} if the record was removed
   */
  public PeerUpdate(final @Nullable PeerRecord<D> previous, final @Nullable PeerRecord<D> current) {
    this.previous = previous;
    this.current = current;
  }

  /**
   * Gets the record that was replaced, as it was stored, also when its removal time had passed.
   *
   * @return the record, or {@code null} if there was none
   */
  public @Nullable PeerRecord<D> getPrevious() {
    return this.previous;
  }

  /**
   * Gets the new record.
   *
   * @return the record, or {@code null} if the record was removed
   */
  public @Nullable PeerRecord<D> getCurrent() {
    return this.current;
  }

}
