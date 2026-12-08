![Logo](images/sweden-connect.png)

# Events

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**Listeners**](#listeners)

2. [**The Federation Client**](#the-federation-client)

3. [**The Cache Stores**](#the-cache-stores)

4. [**Trust Chains**](#trust-chains)

5. [**Trust Marks**](#trust-marks)

6. [**Federation Resolvers**](#federation-resolvers)

7. [**The Peer Registry**](#the-peer-registry)

8. [**Entity Configuration Publishing**](#entity-configuration-publishing)

9. [**The Federation Service Monitor**](#the-federation-service-monitor)

10. [**Spring Events**](#spring-events)

<a name="listeners"></a>
## 1. Listeners

The federation libraries publish events about what happens in the federation: calls to federation services and their outcomes, rejected trust chains and trust marks, changed keys, and peers that are added, removed or found invalid. Applications use them for audit, health reporting and alerts, without parsing logs.

Each area has a listener interface, and every listener interface extends [FederationListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationListener.java). Its methods have default implementations that do nothing, so a listener only implements the events it wants. Each method gets one event object, and every event extends [FederationEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationEvent.java), which gives the time of the event and, with `getName()`, the unique name of its type, for example `federation_peer_added`. Each event class has that name as the constant `NAME`.

The listeners are held by [FederationListeners](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationListeners.java). An application creates one, registers its listeners on it, and gives the same holder to every component that publishes events. Each component calls only the listeners of its own interface. `register` adds a listener for every listener interface it implements, and `add` for one interface.

```java
FederationListeners listeners = new FederationListeners();
listeners.register(new MyPeerListener());
```

Listeners are called synchronously, in the thread that caused the event, in the order they were added. A listener must therefore be fast, and hand slow work, such as writing to a remote audit log, to an executor of its own. A listener that throws is logged, and does not affect the component or the other listeners. An event is only built when a listener of its interface is registered, so a component that nobody listens to does no extra work.

<a name="the-federation-client"></a>
## 2. The Federation Client

The federation client calls the [FederationClientListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationClientListener.java)s of the holder given to its builder with `listeners(...)`, or to its constructor.

| Event | Name | When |
|---|---|---|
| `FederationServiceCallEvent` | `federation_service_call` | After every call to a federation service, also to a `jwks_uri` or `signed_jwks_uri`. |
| `StaleValueUsedEvent` | `federation_stale_value_used` | A fetch or a refresh failed, and the client gave a cached value instead. |
| `EntityKeysChangedEvent` | `federation_entity_keys_changed` | A newly fetched Entity Configuration has other Federation Entity Keys than the cached one it replaces. |

A call event holds the endpoint, the URL, the entity that publishes the endpoint, the outcome, the `FetchError` of a failed call, and the duration of the call. The outcome is `SUCCESS`, `ERROR_RESPONSE` for an error status or a response that is not valid, or `UNREACHABLE` for a timeout or a connection error. An answer that the subject is not known, an HTTP 404 or the error `not_found`, counts as a success, since the service answered. The entity is known when the client was called with an entity identifier or an Entity Configuration; a call with only a URL has none.

Changed keys can only be detected when the Entity Configuration endpoint uses the cache, since there is otherwise nothing to compare with.

<a name="the-cache-stores"></a>
## 3. The Cache Stores

The cache stores call the [CacheStoreListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/CacheStoreListener.java)s of the holder given to their constructors.

| Event | Name | When |
|---|---|---|
| `CacheEntryUnreadableEvent` | `federation_cache_entry_unreadable` | The Redis store finds an entry it cannot read, for example one written in an older format, and removes it. |
| `CacheStoreFullEvent` | `federation_cache_store_full` | The in-memory store becomes full and drops an entry that has not expired. It is published again only after the store has had room in between. |

<a name="trust-chains"></a>
## 4. Trust Chains

[TrustChainBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/TrustChainBuilder.java) and [TrustChainValidator](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/validation/TrustChainValidator.java) call the [TrustChainListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/TrustChainListener.java)s of the holder given to their constructors. `EntityResolver`, `TrustMarkCollector` and `ResolverTrustManager` give their holder to the builder and validator they create.

| Event | Name | When |
|---|---|---|
| `TrustChainRejectedEvent` | `federation_trust_chain_rejected` | A trust chain is not valid. The reason is an untrusted Trust Anchor, a statement that breaks a rule (`SYNTAX`), a statement issued in the future or expired (`TIME`), a signature, a critical claim that is not understood, a `constraints` claim, or a step of the application's own (`OTHER`). |
| `TrustChainRequestLimitEvent` | `federation_trust_chain_request_limit` | A build stops because the request limit is reached. |
| `NoTrustChainEvent` | `federation_no_trust_chain` | No valid trust chain is found for an entity. It holds the failed paths. |

A rejected chain is followed by `NoTrustChainEvent` for the subject if no other chain is valid. A request with an unknown `client_id` normally gives only `NoTrustChainEvent`.

<a name="trust-marks"></a>
## 5. Trust Marks

[TrustMarkCollector](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/TrustMarkCollector.java) calls the [TrustMarkListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/TrustMarkListener.java)s.

| Event | Name | When |
|---|---|---|
| `TrustMarkRejectedEvent` | `federation_trust_mark_rejected` | A trust mark, presented or fetched, is not accepted: no valid chain for the issuer, an issuer that the issuer policy does not accept, a trust mark that is not valid, a status that is not active, or a status that was required but could not be obtained. |
| `TrustMarkCallFailedEvent` | `federation_trust_mark_call_failed` | A call to the trust mark endpoint of an issuer fails. |
| `TrustMarkStatusCallFailedEvent` | `federation_trust_mark_status_call_failed` | A call to the trust mark status endpoint of an issuer fails, at resolution or in the peer registry's status checks. |
| `NoTrustMarkIssuerEvent` | `federation_no_trust_mark_issuer` | There is no issuer to ask for a trust mark type: the fetch policy names none, and the Trust Anchor lists none. |

An answer that the issuer has no trust mark for the subject is not a failure, and gives no event.

<a name="federation-resolvers"></a>
## 6. Federation Resolvers

[ResolverTrustManager](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/ResolverTrustManager.java) and [FederationResolverClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/FederationResolverClient.java) call the [FederationResolverListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/FederationResolverListener.java)s of the holder given to the trust manager.

| Event | Name | When |
|---|---|---|
| `ResolverKeysChangedEvent` | `federation_resolver_keys_changed` | The keys held for a resolver change: at the first load, when the keys before are empty, and after a key rollover. |
| `ResolveResponseRejectedEvent` | `federation_resolve_response_rejected` | A resolve response is rejected: its `iss`, its `sub`, a key that is not the resolver's, or its signature or times. |
| `ResolverCallFailedEvent` | `federation_resolver_call_failed` | A call to the resolver fails. An answer that the subject is not known is not a failure. |

<a name="the-peer-registry"></a>
## 7. The Peer Registry

[FederationPeerSource](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/FederationPeerSource.java) calls the [PeerRegistryListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/PeerRegistryListener.java)s of the holder given to its builder with `listeners(...)`. The events are made from the changes the source makes to its records: every change goes through the store's atomic update, also across nodes, and the event is made from the record the update replaced and the new record, after the change is stored. Only the node whose change was stored sees it, so each change gives one event in the whole deployment, without a separate store of known peers.

| Event | Name | When |
|---|---|---|
| `PeerAddedEvent` | `federation_peer_added` | A peer becomes valid that was not held as valid or invalid before. |
| `PeerInvalidEvent` | `federation_peer_invalid` | A peer becomes invalid, also when it is invalid when first resolved, with the reason. |
| `PeerValidAgainEvent` | `federation_peer_valid_again` | An invalid peer becomes valid. |
| `PeerRetainedEvent` | `federation_peer_retained` | The federation no longer knows a held peer, and it is kept until it expires. |
| `PeerRemovedEvent` | `federation_peer_removed` | A valid, invalid or retained peer is removed: it expired, the federation no longer knows it, or the filter rejects it at resolution. |
| `PeerUpdatedEvent` | `federation_peer_updated` | A valid or invalid peer stays in its state, but its metadata, keys, trust mark types or reason changed. |
| `PeerTrustMarkInactiveEvent` | `federation_peer_trust_mark_inactive` | A status check finds a held trust mark no longer active, and removes it. |

Every peer event holds the peer, the Entity Type of the source, so that an application with one registry per type can tell them apart, and the record: the new one, or for a removed peer the one that was removed. A renewal that changes nothing, or only the times that change at every renewal, gives no event. A peer that the registry's filter rejects only when it is read gives no event, since the stored record does not change. Configured peers give no events: they are held in memory on each node.

A record whose time has run out is removed by the renewal, which gives the event. With Redis, each key's time to live has a margin beyond the record's own end, so that the renewal normally removes it first; the time to live only cleans up if no renewal runs.

<a name="entity-configuration-publishing"></a>
## 8. Entity Configuration Publishing

An [EntityConfigurationProvider](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationProvider.java) calls the [EntityConfigurationListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/EntityConfigurationListener.java)s of the holder given to its builder with `listeners(...)`, or to its constructor.

| Event | Name | When |
|---|---|---|
| `EntityConfigurationSignedEvent` | `federation_entity_configuration_signed` | The Entity Configuration has been signed. It holds `iat`, `exp` and the reasons: the first signing, the time to renew, a renewal requested with `renew()`, a replaced template, changed keys, or a trust mark that was added, replaced or left out. |
| `EntityConfigurationSigningFailedEvent` | `federation_entity_configuration_signing_failed` | The Entity Configuration could not be signed. It tells whether the last one is still served, or the endpoint answers with status 500. |
| `EntityConfigurationTrustMarkFailedEvent` | `federation_entity_configuration_trust_mark_failed` | A trust mark could not be fetched from its issuer, or failed the checks. It tells whether the current trust mark is kept or left out. |

<a name="the-federation-service-monitor"></a>
## 9. The Federation Service Monitor

[FederationServiceMonitor](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/monitor/FederationServiceMonitor.java) keeps the state of each federation service from the call events, for health reporting. It never calls a service itself. A service is an endpoint of an entity, such as the resolve endpoint of a resolver or the trust mark endpoint of an issuer, identified by the entity identifier, or by the URL without its query when the entity is not known.

For each service, `getStates()` gives the outcome, time and duration of the latest call, the time, outcome and error of the latest failure, and the number of failures since the latest success, so that a failure is not hidden by a later success.

```java
FederationServiceMonitor monitor = new FederationServiceMonitor(null);
listeners.register(monitor);
```

The state is kept in a [FederationServiceStateStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/monitor/FederationServiceStateStore.java), by default in memory for one node. `RedisFederationServiceStateStore` in `oidf-spring` shares the state between the nodes of a deployment, so that every node reports the same. Each service's state is kept for a time after the latest call to it, by default 7 days, so that services that are no longer called are forgotten.

<a name="spring-events"></a>
## 10. Spring Events

`oidf-spring` hands the events to Spring's `ApplicationEventPublisher`, wrapped in a [FederationApplicationEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/event/FederationApplicationEvent.java), which is a Spring `ApplicationEvent`. [SpringFederationListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/event/SpringFederationListener.java) implements all listener interfaces and hands every event over.

```java
listeners.register(new SpringFederationListener(applicationEventPublisher));
```

Spring knows the type of the federation event, so a listener receives only the events it declares. Spring matches the type exactly: a listener for a group of events declares a wildcard, and one for `FederationApplicationEvent<?>` receives every federation event.

```java
@EventListener
void peerAdded(FederationApplicationEvent<PeerAddedEvent> event) {
  log.info("New client {}", event.getEvent().getEntityId());
}

@EventListener
void peerChanged(FederationApplicationEvent<? extends PeerEvent> event) {
  ...
}
```

Spring calls its listeners synchronously by default, so they too run in the thread that caused the event. A Spring listener that does slow work is made asynchronous with `@Async`.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
