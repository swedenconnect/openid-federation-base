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
package se.swedenconnect.oidf.base.trust.peer;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * The application's check of a peer, and the place where it attaches its own data to the peer. For example, an
 * OpenID Provider checks that a Relying Party's redirect URIs follow its own rules. The validator sees the effective
 * metadata with the keys resolved. It runs after the filters, each time a federation peer is resolved or its keys
 * change, and when a configured peer is read for the first time or its keys change.
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
@FunctionalInterface
public interface PeerValidator<D> {

  /**
   * Checks a peer.
   *
   * @param candidate the peer as resolved, with its effective metadata and trust marks, in the state
   *     {@link PeerState#VALID} and with the data of the previous record
   * @param previous the previous record of the peer, or {@code null} if there is none, for keeping data that cannot
   *     be fetched again
   * @return the result
   */
  @NonNull PeerValidation<D> validate(final @NonNull PeerRecord<D> candidate, final @Nullable PeerRecord<D> previous);

}
