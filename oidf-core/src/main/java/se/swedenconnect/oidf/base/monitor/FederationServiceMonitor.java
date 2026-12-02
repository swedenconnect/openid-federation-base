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
package se.swedenconnect.oidf.base.monitor;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;

import java.util.List;

/**
 * Keeps track of how the calls to each federation service go, from the {@link FederationServiceCallEvent}s of the
 * federation client: every endpoint of every entity that is called. It never calls a service itself. The states are
 * the base of a health report.
 * <p>
 * The monitor is a {@link FederationClientListener}, and is registered on the
 * {@link se.swedenconnect.oidf.base.event.FederationListeners} given to the federation client.
 * </p>
 *
 * @author Martin Lindström
 */
public class FederationServiceMonitor implements FederationClientListener {

  /** Where the state is kept. */
  private final FederationServiceStateStore store;

  /**
   * Constructor.
   *
   * @param store where the state is kept, or {@code null} for an {@link InMemoryFederationServiceStateStore}
   */
  public FederationServiceMonitor(final @Nullable FederationServiceStateStore store) {
    this.store = store != null ? store : new InMemoryFederationServiceStateStore();
  }

  /**
   * Records the call.
   */
  @Override
  public void onServiceCall(final @NonNull FederationServiceCallEvent event) {
    this.store.record(event);
  }

  /**
   * Gets the state of every service that has been called.
   *
   * @return the states
   */
  public @NonNull List<FederationServiceState> getStates() {
    return this.store.getStates();
  }

}
