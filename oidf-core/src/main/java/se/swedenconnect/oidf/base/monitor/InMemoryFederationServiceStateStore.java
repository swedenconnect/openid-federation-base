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
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A {@link FederationServiceStateStore} in memory, for one node.
 *
 * @author Martin Lindström
 */
public class InMemoryFederationServiceStateStore implements FederationServiceStateStore {

  /** The states, by key. */
  private final Map<String, FederationServiceState> states = new ConcurrentHashMap<>();

  /** {@inheritDoc} */
  @Override
  public void record(final @NonNull FederationServiceCallEvent event) {
    Objects.requireNonNull(event, "event must not be null");
    this.states.compute(FederationServiceState.keyOf(event),
        (key, previous) -> FederationServiceState.after(previous, event));
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull List<FederationServiceState> getStates() {
    return List.copyOf(this.states.values());
  }

}
