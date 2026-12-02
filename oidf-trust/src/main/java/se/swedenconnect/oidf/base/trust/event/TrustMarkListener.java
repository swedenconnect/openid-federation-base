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
package se.swedenconnect.oidf.base.trust.event;

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.event.FederationListener;

/**
 * Listener for the events of collecting trust marks.
 *
 * @author Martin Lindström
 */
public interface TrustMarkListener extends FederationListener {

  /**
   * Called when a trust mark is not accepted.
   *
   * @param event the event
   */
  default void onTrustMarkRejected(final @NonNull TrustMarkRejectedEvent event) {
  }

  /**
   * Called when a call to the trust mark endpoint of an issuer fails.
   *
   * @param event the event
   */
  default void onTrustMarkCallFailed(final @NonNull TrustMarkCallFailedEvent event) {
  }

  /**
   * Called when a call to the trust mark status endpoint of an issuer fails.
   *
   * @param event the event
   */
  default void onTrustMarkStatusCallFailed(final @NonNull TrustMarkStatusCallFailedEvent event) {
  }

  /**
   * Called when there is no issuer to ask for a trust mark type.
   *
   * @param event the event
   */
  default void onNoTrustMarkIssuer(final @NonNull NoTrustMarkIssuerEvent event) {
  }

}
