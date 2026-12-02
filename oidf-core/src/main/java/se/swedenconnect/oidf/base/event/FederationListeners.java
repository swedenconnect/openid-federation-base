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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiConsumer;
import java.util.function.Supplier;

/**
 * Holds the listeners of the federation libraries, by listener interface. An application creates one, registers its
 * listeners on it, and gives the same holder to every component that publishes events, for example the federation
 * client and the peer registry. Each component calls only the listeners of its own listener interface.
 * <p>
 * Listeners are called synchronously, in the thread that caused the event, in the order they were added. A listener
 * that throws is logged, and does not affect the component or the other listeners. An event is only built when a
 * listener of its interface is registered.
 * </p>
 *
 * @author Martin Lindström
 */
public final class FederationListeners {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(FederationListeners.class);

  /** The listeners by listener interface. */
  private final Map<Class<? extends FederationListener>, List<FederationListener>> listeners =
      new ConcurrentHashMap<>();

  /**
   * Adds a listener for one listener interface.
   *
   * @param type the listener interface
   * @param listener the listener
   * @param <L> the listener interface
   * @return this holder
   * @throws IllegalArgumentException if the type is not an interface that extends {@link FederationListener}
   */
  public <L extends FederationListener> @NonNull FederationListeners add(final @NonNull Class<L> type,
      final @NonNull L listener) {
    Objects.requireNonNull(listener, "listener must not be null");
    if (!isListenerInterface(Objects.requireNonNull(type, "type must not be null"))) {
      throw new IllegalArgumentException("%s is not a listener interface".formatted(type.getName()));
    }
    this.listeners.computeIfAbsent(type, t -> new CopyOnWriteArrayList<>()).add(listener);
    return this;
  }

  /**
   * Adds a listener for every listener interface it implements.
   *
   * @param listener the listener
   * @return this holder
   * @throws IllegalArgumentException if the listener implements no listener interface
   */
  @SuppressWarnings("unchecked")
  public @NonNull FederationListeners register(final @NonNull FederationListener listener) {
    final Set<Class<?>> types = listenerInterfaces(Objects.requireNonNull(listener, "listener must not be null")
        .getClass());
    if (types.isEmpty()) {
      throw new IllegalArgumentException(
          "%s implements no listener interface".formatted(listener.getClass().getName()));
    }
    types.forEach(type -> this.listeners.computeIfAbsent((Class<? extends FederationListener>) type,
        t -> new CopyOnWriteArrayList<>()).add(listener));
    return this;
  }

  /**
   * Removes a listener from every listener interface it was added for.
   *
   * @param listener the listener
   * @return whether it was found
   */
  public boolean remove(final @NonNull FederationListener listener) {
    Objects.requireNonNull(listener, "listener must not be null");
    boolean removed = false;
    for (final List<FederationListener> list : this.listeners.values()) {
      removed |= list.remove(listener);
    }
    return removed;
  }

  /**
   * Tells whether any listener of a listener interface is registered, for a component that would do extra work for
   * an event, such as timing a call.
   *
   * @param type the listener interface
   * @return whether there is a listener
   */
  public boolean hasListeners(final @NonNull Class<? extends FederationListener> type) {
    final List<FederationListener> list = this.listeners.get(Objects.requireNonNull(type, "type must not be null"));
    return list != null && !list.isEmpty();
  }

  /**
   * Publishes an event to the listeners of a listener interface. The event is only built if there is a listener.
   *
   * @param type the listener interface
   * @param event builds the event
   * @param method calls the listener method of the event
   * @param <L> the listener interface
   * @param <E> the type of the event
   */
  public <L extends FederationListener, E extends FederationEvent> void publish(final @NonNull Class<L> type,
      final @NonNull Supplier<E> event, final @NonNull BiConsumer<L, E> method) {
    final List<FederationListener> list = this.listeners.get(Objects.requireNonNull(type, "type must not be null"));
    if (list == null || list.isEmpty()) {
      return;
    }
    final E built = Objects.requireNonNull(event.get(), "The event must not be null");
    for (final FederationListener listener : list) {
      try {
        method.accept(type.cast(listener), built);
      }
      catch (final RuntimeException e) {
        log.warn("The listener {} failed on the event {}: {}", listener, built.getName(), e.getMessage(), e);
      }
    }
  }

  /**
   * Gets the listener interfaces a class implements.
   *
   * @param type the class
   * @return the listener interfaces
   */
  private static @NonNull Set<Class<?>> listenerInterfaces(final @NonNull Class<?> type) {
    final Set<Class<?>> found = new LinkedHashSet<>();
    for (Class<?> current = type; current != null; current = current.getSuperclass()) {
      for (final Class<?> implemented : current.getInterfaces()) {
        collect(implemented, found);
      }
    }
    return found;
  }

  /**
   * Adds an interface and the interfaces it extends, if they are listener interfaces.
   *
   * @param type the interface
   * @param found the listener interfaces found so far
   */
  private static void collect(final @NonNull Class<?> type, final @NonNull Set<Class<?>> found) {
    if (isListenerInterface(type)) {
      found.add(type);
    }
    for (final Class<?> extended : type.getInterfaces()) {
      collect(extended, found);
    }
  }

  /**
   * Tells whether a type is a listener interface: an interface that extends {@link FederationListener}, other than
   * {@link FederationListener} itself.
   *
   * @param type the type
   * @return whether it is a listener interface
   */
  private static boolean isListenerInterface(final @NonNull Class<?> type) {
    return type.isInterface() && type != FederationListener.class && FederationListener.class.isAssignableFrom(type);
  }

}
