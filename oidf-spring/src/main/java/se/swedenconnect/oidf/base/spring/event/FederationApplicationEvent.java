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
package se.swedenconnect.oidf.base.spring.event;

import org.jspecify.annotations.NonNull;
import org.springframework.context.ApplicationEvent;
import org.springframework.core.ResolvableType;
import org.springframework.core.ResolvableTypeProvider;
import se.swedenconnect.oidf.base.LibraryVersion;
import se.swedenconnect.oidf.base.event.FederationEvent;

import java.io.Serial;
import java.util.Objects;

/**
 * A Spring {@link ApplicationEvent} that holds an event of the federation libraries. The type of the event is known to
 * Spring, so a listener receives only the events of the type it declares, for example
 * {@code @EventListener void peerAdded(FederationApplicationEvent<PeerAddedEvent> event)}. Spring matches the type
 * exactly: a listener for a group of events declares a wildcard, such as
 * {@code FederationApplicationEvent<? extends PeerEvent>}, and a listener for {@code FederationApplicationEvent<?>}
 * receives every federation event.
 *
 * @param <E> the type of the federation event
 * @author Martin Lindström
 */
public class FederationApplicationEvent<E extends FederationEvent> extends ApplicationEvent
    implements ResolvableTypeProvider {

  /** For serialization. */
  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /**
   * Constructor.
   *
   * @param event the federation event
   */
  public FederationApplicationEvent(final @NonNull E event) {
    super(Objects.requireNonNull(event, "event must not be null"));
  }

  /**
   * Gets the federation event.
   *
   * @return the event
   */
  @SuppressWarnings("unchecked")
  public @NonNull E getEvent() {
    return (E) this.getSource();
  }

  /**
   * Gives the type of the event with its type parameter, so that Spring calls only the listeners for it.
   */
  @Override
  public @NonNull ResolvableType getResolvableType() {
    return ResolvableType.forClassWithGenerics(this.getClass(), ResolvableType.forInstance(this.getSource()));
  }

}
