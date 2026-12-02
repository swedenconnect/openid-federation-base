![Logo](images/sweden-connect.png)

# Events

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Listeners

The federation libraries publish events about what happens in the federation: calls to federation services and their outcomes, rejected trust chains and trust marks, changed keys, and peers that are added, removed or found invalid. Applications use them for audit, health reporting and alerts, without parsing logs.

Each area has a listener interface, and every listener interface extends [FederationListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationListener.java). Its methods have default implementations that do nothing, so a listener only implements the events it wants. Each method gets one event object, and every event extends [FederationEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationEvent.java), which gives the time of the event and, with `getName()`, the unique name of its type, for example `federation_peer_added`. Each event class has that name as the constant `NAME`.

The listeners are held by [FederationListeners](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationListeners.java). An application creates one, registers its listeners on it, and gives the same holder to every component that publishes events. Each component calls only the listeners of its own interface. `register` adds a listener for every listener interface it implements, and `add` for one interface.

```java
FederationListeners listeners = new FederationListeners();
listeners.register(new MyPeerListener());
```

Listeners are called synchronously, in the thread that caused the event, in the order they were added. A listener must therefore be fast, and hand slow work, such as writing to a remote audit log, to an executor of its own. A listener that throws is logged, and does not affect the component or the other listeners. An event is only built when a listener of its interface is registered, so a component that nobody listens to does no extra work.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
