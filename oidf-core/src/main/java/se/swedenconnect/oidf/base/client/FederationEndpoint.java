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
package se.swedenconnect.oidf.base.client;

/**
 * The endpoints of a {@link FederationClient}, used to set the cache mode and cache times per endpoint.
 *
 * @author Martin Lindström
 */
public enum FederationEndpoint {

  /** The Entity Configuration at {@code /.well-known/openid-federation}, or at an {@code ec_location}. */
  ENTITY_CONFIGURATION,

  /** The fetch endpoint, giving Subordinate Statements. */
  FETCH,

  /** The subordinate listing endpoint. */
  SUBORDINATE_LISTING,

  /** The trust mark endpoint. */
  TRUST_MARK,

  /** The trust marked entities listing endpoint. */
  TRUST_MARKED_LISTING,

  /** The trust mark status endpoint. */
  TRUST_MARK_STATUS,

  /** The resolve endpoint. */
  RESOLVE

}
