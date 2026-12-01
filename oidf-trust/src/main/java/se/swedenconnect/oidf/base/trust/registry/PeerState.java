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
package se.swedenconnect.oidf.base.trust.registry;

/**
 * The state of a peer in the peer registry.
 *
 * @author Martin Lindström
 */
public enum PeerState {

  /** The peer was resolved and accepted by the filters and the validator, and can be used. */
  VALID,

  /**
   * The peer was resolved and accepted by the filters, but the validator found a problem with it. It is held with its
   * data and the reason, and is not used.
   */
  INVALID,

  /** A filter turned the peer away. Only the reason is held. */
  REJECTED,

  /** The federation does not know the peer. */
  NOT_FOUND

}
