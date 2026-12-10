![Logo](images/sweden-connect.png)

# Events and Audit Logging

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

11. [**Audit Logging**](#audit-logging)

    11.1. [Setting Up Auditing](#setting-up-auditing)

    11.2. [The Common Structure](#common-structure)

    11.3. [Federation Peer Event](#federation_peer_event)

    11.4. [Entity Configuration Issued](#federation_entity_configuration_issued)

    11.5. [Federation Error](#federation_error)

    11.6. [Changing What an Event Holds](#replacing-a-transformer)

12. [**Metrics**](#metrics)

    12.1. [The Entity Tag](#the-entity-tag)

<a name="listeners"></a>
## 1. Listeners

The federation libraries publish events about what happens in the federation, such as calls to federation services and their outcomes, rejected trust chains and trust marks, changed keys, and peers that are added, removed or found invalid. Applications use them for audit, health reporting and alerts, without parsing logs.

Each area has a listener interface, and every listener interface extends [FederationListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationListener.java). Its methods have default implementations that do nothing, so a listener only implements the events it wants. Each method gets one event object, and every event extends [FederationEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationEvent.java), which gives the time of the event and, with `getName()`, the unique name of its type, for example `federation_peer_added`. Each event class has that name as the constant `NAME`.

An event that reports a failure also has the error code of the failure, with `getErrorCode()`, see [Error Codes](error-codes.html).

The listeners are held by [FederationListeners](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationListeners.java). An application creates one, registers its listeners on it, and gives the same holder to every component that publishes events. Each component calls only the listeners of its own interface. `register` adds a listener for every listener interface it implements, and `add` for one interface.

```java
final FederationListeners listeners = new FederationListeners();
listeners.register(new MyPeerListener());
```

Listeners are called synchronously, in the thread that caused the event, in the order they were added. A listener must therefore be fast, and hand slow work, such as writing to a remote audit log, to an executor of its own. A listener that throws is logged, and does not affect the component or the other listeners. An event is only built when a listener of its interface is registered, so a component that nobody listens to does no extra work.

<a name="the-federation-client"></a>
## 2. The Federation Client

The federation client calls the [FederationClientListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationClientListener.java)s of the holder given to its builder with `listeners(...)`, or to its constructor.

| Event | Name | When |
| :--- | :--- | :--- |
| [FederationServiceCallEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/FederationServiceCallEvent.java) | `federation_service_call` | After every call to a federation service, also to a `jwks_uri` or `signed_jwks_uri`. |
| [StaleValueUsedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/StaleValueUsedEvent.java) | `federation_stale_value_used` | A fetch or a refresh failed, and the client gave a cached value instead. |
| [EntityKeysChangedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/EntityKeysChangedEvent.java) | `federation_entity_keys_changed` | A newly fetched Entity Configuration has other Federation Entity Keys than the cached one it replaces. |

A call event holds the endpoint, the URL, the entity that publishes the endpoint, the outcome, the [FetchError](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FetchError.java) of a failed call, and the duration of the call. The outcome is `SUCCESS`, `ERROR_RESPONSE` for an error status or a response that is not valid, or `UNREACHABLE` for a timeout or a connection error. An answer that the subject is not known, an HTTP 404 or the error `not_found`, counts as a success, since the service answered. The entity is known when the client was called with an entity identifier or an Entity Configuration. A call with only a URL has none.

Changed keys can only be detected when the Entity Configuration endpoint uses the cache, since there is otherwise nothing to compare with.

<a name="the-cache-stores"></a>
## 3. The Cache Stores

The cache stores call the [CacheStoreListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/CacheStoreListener.java)s of the holder given to their constructors.

| Event | Name | When |
| :--- | :--- | :--- |
| [CacheEntryUnreadableEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/CacheEntryUnreadableEvent.java) | `federation_cache_entry_unreadable` | The Redis store finds an entry it cannot read, for example one written in an older format, and removes it. |
| [CacheStoreFullEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/CacheStoreFullEvent.java) | `federation_cache_store_full` | The in-memory store becomes full and drops an entry that has not expired. It is published again only after the store has had room in between. |

<a name="trust-chains"></a>
## 4. Trust Chains

[TrustChainBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/TrustChainBuilder.java) and [TrustChainValidator](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/validation/TrustChainValidator.java) call the [TrustChainListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/TrustChainListener.java)s of the holder given to their constructors. [EntityResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/EntityResolver.java), [TrustMarkCollector](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/TrustMarkCollector.java) and [ResolverTrustManager](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/ResolverTrustManager.java) give their holder to the builder and validator they create.

| Event | Name | When |
| :--- | :--- | :--- |
| [TrustChainRejectedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/TrustChainRejectedEvent.java) | `federation_trust_chain_rejected` | A trust chain is not valid. The reason is an untrusted Trust Anchor, a statement that breaks a rule (`SYNTAX`), a statement issued in the future or expired (`TIME`), a signature, a critical claim that is not understood, a `constraints` claim, or a step of the application's own (`OTHER`). |
| [TrustChainRequestLimitEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/TrustChainRequestLimitEvent.java) | `federation_trust_chain_request_limit` | A build stops because the request limit is reached. |
| [NoTrustChainEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/NoTrustChainEvent.java) | `federation_no_trust_chain` | No valid trust chain is found for an entity. It holds the failed paths. |

A rejected chain is followed by [NoTrustChainEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/NoTrustChainEvent.java) for the subject if no other chain is valid. A request with an unknown `client_id` normally gives only [NoTrustChainEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/NoTrustChainEvent.java).

<a name="trust-marks"></a>
## 5. Trust Marks

[TrustMarkCollector](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/TrustMarkCollector.java) calls the [TrustMarkListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/TrustMarkListener.java)s.

| Event | Name | When |
| :--- | :--- | :--- |
| [TrustMarkRejectedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/TrustMarkRejectedEvent.java) | `federation_trust_mark_rejected` | A trust mark, presented or fetched, is not accepted. The reason is no valid chain for the issuer, an issuer that the issuer policy does not accept, a trust mark that is not valid, a status that is not active, or a status that was required but could not be obtained. |
| [TrustMarkCallFailedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/TrustMarkCallFailedEvent.java) | `federation_trust_mark_call_failed` | A call to the trust mark endpoint of an issuer fails. |
| [TrustMarkStatusCallFailedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/TrustMarkStatusCallFailedEvent.java) | `federation_trust_mark_status_call_failed` | A call to the trust mark status endpoint of an issuer fails, at resolution or in the peer registry's status checks. |
| [NoTrustMarkIssuerEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/NoTrustMarkIssuerEvent.java) | `federation_no_trust_mark_issuer` | There is no issuer to ask for a trust mark type, since the fetch policy names none and the Trust Anchor lists none. |

An answer that the issuer has no trust mark for the subject is not a failure, and gives no event.

<a name="federation-resolvers"></a>
## 6. Federation Resolvers

[ResolverTrustManager](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/ResolverTrustManager.java) and [FederationResolverClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/FederationResolverClient.java) call the [FederationResolverListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/FederationResolverListener.java)s of the holder given to the trust manager.

| Event | Name | When |
| :--- | :--- | :--- |
| [ResolverKeysChangedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/ResolverKeysChangedEvent.java) | `federation_resolver_keys_changed` | The keys held for a resolver change, at the first load, when the keys before are empty, and after a key rollover. |
| [ResolveResponseRejectedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/ResolveResponseRejectedEvent.java) | `federation_resolve_response_rejected` | A resolve response is rejected because of its `iss`, its `sub`, a key that is not the resolver's, or its signature or times. |
| [ResolverCallFailedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/ResolverCallFailedEvent.java) | `federation_resolver_call_failed` | A call to the resolver fails. An answer that the subject is not known is not a failure. |

<a name="the-peer-registry"></a>
## 7. The Peer Registry

[FederationPeerSource](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/FederationPeerSource.java) calls the [PeerRegistryListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/PeerRegistryListener.java)s of the holder given to its builder with `listeners(...)`. The events are made from the changes the source makes to its records. Every change goes through the store's atomic update, also across nodes, and the event is made from the record the update replaced and the new record, after the change is stored. Only the node whose change was stored sees it, so each change gives one event in the whole deployment, without a separate store of known peers.

| Event | Name | When |
| :--- | :--- | :--- |
| [PeerAddedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/PeerAddedEvent.java) | `federation_peer_added` | A peer becomes valid that was not held as valid or invalid before. |
| [PeerInvalidEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/PeerInvalidEvent.java) | `federation_peer_invalid` | A peer becomes invalid, also when it is invalid when first resolved, with the reason. |
| [PeerValidAgainEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/PeerValidAgainEvent.java) | `federation_peer_valid_again` | An invalid peer becomes valid. |
| [PeerRetainedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/PeerRetainedEvent.java) | `federation_peer_retained` | The federation no longer knows a held peer, and it is kept until it expires. |
| [PeerRemovedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/PeerRemovedEvent.java) | `federation_peer_removed` | A valid, invalid or retained peer is removed because it expired, the federation no longer knows it, or the filter rejects it at resolution. |
| [PeerUpdatedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/PeerUpdatedEvent.java) | `federation_peer_updated` | A valid or invalid peer stays in its state, but its metadata, keys, trust mark types or reason changed. |
| [PeerTrustMarkInactiveEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/event/PeerTrustMarkInactiveEvent.java) | `federation_peer_trust_mark_inactive` | A status check finds a held trust mark no longer active, and removes it. |

Every peer event holds the peer, the Entity Type of the source, so that an application with one registry per type can tell them apart, and the record, which is the new one, or for a removed peer the one that was removed. A renewal that changes nothing, or only the times that change at every renewal, gives no event. A peer that the registry's filter rejects only when it is read gives no event, since the stored record does not change. Configured peers give no events, since they are held in memory on each node.

A record whose time has run out is removed by the renewal, which gives the event. With Redis, each key's time to live has a margin beyond the record's own end, so that the renewal normally removes it first. The time to live only cleans up if no renewal runs.

<a name="entity-configuration-publishing"></a>
## 8. Entity Configuration Publishing

An [EntityConfigurationProvider](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationProvider.java) calls the [EntityConfigurationListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/EntityConfigurationListener.java)s of the holder given to its builder with `listeners(...)`, or to its constructor.

| Event | Name | When |
| :--- | :--- | :--- |
| [EntityConfigurationIssuedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/EntityConfigurationIssuedEvent.java) | `federation_entity_configuration_issued` | The Entity Configuration has been issued, that is, signed. It holds the issued Entity Configuration and the reasons, such as the first signing, the time to renew, a renewal requested with `renew()`, a replaced template, changed keys, or a trust mark that was added, replaced or left out. |
| [EntityConfigurationSigningFailedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/EntityConfigurationSigningFailedEvent.java) | `federation_entity_configuration_signing_failed` | The Entity Configuration could not be signed. It tells whether the last one is still served, or the endpoint answers with status 500. |
| [EntityConfigurationTrustMarkFailedEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/EntityConfigurationTrustMarkFailedEvent.java) | `federation_entity_configuration_trust_mark_failed` | A trust mark could not be fetched from its issuer, or failed the checks. It tells whether the current trust mark is kept or left out. |

<a name="the-federation-service-monitor"></a>
## 9. The Federation Service Monitor

[FederationServiceMonitor](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/monitor/FederationServiceMonitor.java) keeps the state of each federation service from the call events, for health reporting. It never calls a service itself. A service is an endpoint of an entity, such as the resolve endpoint of a resolver or the trust mark endpoint of an issuer, identified by the entity identifier, or by the URL without its query when the entity is not known.

For each service, `getStates()` gives the outcome, time and duration of the latest call, the time, outcome and error of the latest failure, and the number of failures since the latest success, so that a failure is not hidden by a later success.

```java
final FederationServiceMonitor monitor = new FederationServiceMonitor(null);
listeners.register(monitor);
```

The state is kept in a [FederationServiceStateStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/monitor/FederationServiceStateStore.java), by default in memory. Each node of a deployment keeps the state of the calls it has made itself. A view of the services across all nodes is given by the metrics, see [Section 12](#metrics), [Metrics](#metrics).

<a name="spring-events"></a>
## 10. Spring Events

`oidf-spring` hands the events to Spring's `ApplicationEventPublisher`, wrapped in a [FederationApplicationEvent](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/event/FederationApplicationEvent.java), which is a Spring `ApplicationEvent`. [SpringFederationListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/event/SpringFederationListener.java) implements all listener interfaces and hands every event over.

```java
listeners.register(new SpringFederationListener(applicationEventPublisher));
```

Spring knows the type of the federation event, so a listener receives only the events it declares. Spring matches the type exactly, so a listener for a group of events declares a wildcard, and one for `FederationApplicationEvent<?>` receives every federation event.

```java
@EventListener
void peerAdded(final FederationApplicationEvent<PeerAddedEvent> event) {
  log.info("New client {}", event.getEvent().getEntityId());
}

@EventListener
void peerChanged(final FederationApplicationEvent<? extends PeerEvent> event) {
  ...
}
```

Spring calls its listeners synchronously by default, so they too run in the thread that caused the event. A Spring listener that does slow work is made asynchronous with `@Async`.

With the Spring Boot starter and spring-audit-support, some of the events are also written as audit events, see [Section 11](#audit-logging), [Audit Logging](#audit-logging).

<a name="audit-logging"></a>
## 11. Audit Logging

The libraries record the decisions of the peer registries, the Entity Configurations that the application issues, and federation errors as audit events. They do so with [spring-audit-support](https://docs.swedenconnect.se/spring-audit-support). The libraries publish their events as Spring application events, transformers turn some of them into structured audit events, and the repositories that spring-audit-support sets up from the `audit.*` properties store them.

The audit events are for applications that use the [Spring Boot starter](spring-boot.html), which registers the transformers. This section documents the audit events and how to change what an event holds. How spring-audit-support works, and how audit logging is configured, is described in its own documentation.

<a name="setting-up-auditing"></a>
### 11.1. Setting Up Auditing

When spring-audit-support is on the class path, the Spring Boot starter registers the transformers, so the application produces audit events without any code. Include the spring-audit-support starter:

```xml
<dependency>
  <groupId>se.swedenconnect.spring.audit</groupId>
  <artifactId>audit-support-spring-boot-starter</artifactId>
  <version>${audit-support.version}</version>
</dependency>
```

Two things are left to the application:

- **The application name.** spring-audit-support puts the name of the application in every audit event and refuses to start without one. Set `spring.application.name`, see [The application name is required](https://docs.swedenconnect.se/spring-audit-support/configuration.html#application-name-is-required).
- **Where the events go.** Configure one or more repositories under `audit.repository`. Without any, the events are kept in a bounded in-memory repository. See [Configuration](https://docs.swedenconnect.se/spring-audit-support/configuration.html) and [Repositories](https://docs.swedenconnect.se/spring-audit-support/repositories.html).

```yaml
spring:
  application:
    name: my-op

audit:
  repository:
    file:
      log-file: /var/log/op/audit.log
```

The audit events are turned off with `oidf.audit.enabled: false`, and a single audit type is left out with `audit.repository.exclude-events`.

<a name="common-structure"></a>
### 11.2. The Common Structure

Every event has the common structure of spring-audit-support, see [The audit event](https://docs.swedenconnect.se/spring-audit-support/usage.html#the-audit-event). Its fields are `type`, `timestamp`, `application`, `correlation_id`, `trace_id`, `principal` and `data`.

- **The principal** is always spring-audit-support's system principal, `system`, since the events come from the system, not from a user.
- **The timestamp** is the time of the federation event.
- **The correlation and trace IDs** are those of the thread that caused the event, as spring-audit-support picks them up. Events from background jobs have none.

Times in the data are written as ISO-8601 instants. A member without a value is left out.

An error is described by the `error` object of spring-audit-support:

| Parameter | Description | Type |
| :--- | :--- | :--- |
| `error.code` | The error code, of the form `error.oidf.<code>`. The codes are listed in [Error Codes](error-codes.html). | String |
| `error.message` | What went wrong. | String |

<a name="federation_peer_event"></a>
### 11.3. Federation Peer Event

**Type:** `federation_peer_event`

**Description:** A peer registry made a decision about a peer. It added it, removed it, found it invalid or valid again, kept it although the federation no longer knows it, or removed one of its trust marks after a status check. Which of these is given by the root field `peer_event`, next to `type`:

| `peer_event` | When |
| :--- | :--- |
| `federation_peer_added` | A peer became valid that was not held before. |
| `federation_peer_invalid` | A peer became invalid, also when it is invalid when it is first resolved. |
| `federation_peer_valid_again` | An invalid peer became valid. |
| `federation_peer_retained` | The federation no longer knows a held peer, and it is kept until it expires. |
| `federation_peer_removed` | A peer was removed because it expired, the federation no longer knows it, or the filter rejects it. |
| `federation_peer_trust_mark_inactive` | A status check found a trust mark of the peer no longer active, and it was removed. If the filter requires the trust mark type, a `federation_peer_removed` event follows. |

When the events occur is described in [Section 7](#the-peer-registry), [The Peer Registry](#the-peer-registry). Configured peers give no events. With Redis, each change is audited once for the whole deployment.

**Audit data:** `peer`, for every event. The peer as it is after the event.

| Parameter | Description | Type |
| :--- | :--- | :--- |
| `peer.entity_id` | The entity identifier of the peer. | String |
| `peer.entity_type` | The Entity Type of the registry, for example `openid_provider`. | String |
| `peer.source` | Where the peer comes from, which is `federation` or the name of a source of configured peers. | String |
| `peer.trust_anchor` | The Trust Anchor the peer was resolved under. Absent for a peer that is not from the federation. | String |
| `peer.trust_mark_types` | The trust mark types that the peer holds. | List of strings |
| `peer.expires_at` | When the record of the peer expires. Absent if it does not expire. | Instant |

For `federation_peer_invalid`, also `error`, see [Section 11.2](#common-structure), [The Common Structure](#common-structure). The code is the error code of the failure, for example `error.oidf.fetch-timeout` when the keys of the peer could not be obtained, or `error.oidf.general` when the application's validator rejected the peer.

For `federation_peer_removed`, also:

| Parameter | Description | Type |
| :--- | :--- | :--- |
| `reason` | Why the peer was removed, for example `Expired` or `Not known by the federation`. | String |

For `federation_peer_trust_mark_inactive`, also:

| Parameter | Description | Type |
| :--- | :--- | :--- |
| `trust_mark.type` | The type of the trust mark that was removed. | String |
| `trust_mark.issuer` | The issuer of the trust mark. | String |
| `trust_mark.status` | The status that the issuer gave, for example `revoked` or `expired`. | String |

```json
{
  "type": "federation_peer_event",
  "timestamp": "2026-12-09T10:15:30Z",
  "application": { "name": "my-rp" },
  "principal": "system",
  "peer_event": "federation_peer_trust_mark_inactive",
  "data": {
    "peer": {
      "entity_id": "https://op.example.com",
      "entity_type": "openid_provider",
      "source": "federation",
      "trust_anchor": "https://fed.example.com",
      "trust_mark_types": ["https://fed.example.com/trust-mark/loa3"],
      "expires_at": "2026-12-16T10:15:30Z"
    },
    "trust_mark": {
      "type": "https://fed.example.com/trust-mark/op",
      "issuer": "https://tmi.example.com",
      "status": "revoked"
    }
  }
}
```

<a name="federation_entity_configuration_issued"></a>
### 11.4. Entity Configuration Issued

**Type:** `federation_entity_configuration_issued`

**Description:** The application issued, that is signed, an Entity Configuration of one of its own entities. This happens at the first request, when it is time to renew, when a renewal is requested, and when the keys, the trust marks or the content change. See [Publishing the Entity Configuration](publishing-entity-configuration.html). A key rollover can be followed in these events. A new key is first published in `key_ids`, then signs, and the old one is finally left out.

**Audit data:**

| Parameter | Description | Type |
| :--- | :--- | :--- |
| `entity_configuration.entity_id` | The entity identifier. | String |
| `entity_configuration.issued_at` | The `iat` of the Entity Configuration. | Instant |
| `entity_configuration.expires_at` | The `exp` of the Entity Configuration. | Instant |
| `entity_configuration.kid` | The key identifier of the key that signed it. | String |
| `entity_configuration.key_ids` | The key identifiers of the Federation Entity Keys in its `jwks`. | List of strings |
| `entity_configuration.authority_hints` | Its `authority_hints`. Absent if it has none. | List of strings |
| `entity_configuration.trust_marks` | Its trust marks, each an object with `type` and `issuer`. Absent if it has none. | List of objects |
| `reasons` | Why it was issued, one or more of `first_signing`, `renewal_due`, `renewal_requested`, `template_replaced`, `keys_changed` and `trust_marks_changed`. | List of strings |

The metadata is not included.

<a name="federation_error"></a>
### 11.5. Federation Error

**Type:** `federation_error`

**Description:** A federation error that an operator should be able to follow up. An Entity Configuration of the application could not be signed, a trust mark for it could not be fetched from its issuer or failed the checks, or a resolve response from a federation resolver was rejected. The application goes on working where it can, for example by serving the last signed Entity Configuration while it is valid. The health indicators show the current state, see [Section 10](spring-boot.html#monitoring-and-actuator), [Monitoring and Actuator](spring-boot.html#monitoring-and-actuator), of [The Spring Boot Starter](spring-boot.html).

**Audit data:** `error`, see [Section 11.2](#common-structure), [The Common Structure](#common-structure), and the objects the error concerns:

| Parameter | Description | Type |
| :--- | :--- | :--- |
| `entity_configuration.entity_id` | The entity whose Entity Configuration or trust mark failed. Absent for a rejected resolve response. | String |
| `trust_mark.type` | The trust mark type that failed. Present only when a trust mark failed. | String |
| `trust_mark.issuer` | The issuer of the trust mark. Present only when a trust mark failed. | String |
| `resolve_request.resolver` | The federation resolver. Present only for a rejected resolve response. | String |
| `resolve_request.subject` | The entity that was resolved. Present only for a rejected resolve response. | String |
| `resolve_request.trust_anchor` | The Trust Anchor asked for. Present only for a rejected resolve response. | String |

<a name="replacing-a-transformer"></a>
### 11.6. Changing What an Event Holds

Each audit type has a transformer, registered as a bean by the auto-configuration:

| Type | Transformer |
| :--- | :--- |
| `federation_peer_event` | [FederationPeerEventTransformer](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/audit/FederationPeerEventTransformer.java) |
| `federation_entity_configuration_issued` | [EntityConfigurationIssuedEventTransformer](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/audit/EntityConfigurationIssuedEventTransformer.java) |
| `federation_error` | [FederationErrorEventTransformer](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/audit/FederationErrorEventTransformer.java) |

They are found in the [se.swedenconnect.oidf.base.spring.audit](https://github.com/swedenconnect/openid-federation-base/tree/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/audit) package. A transformer is only created if the application has not declared a bean of the same type, so an application replaces one by declaring its own bean of that type. Document a changed event in the same way as on this page, see [Documenting Audit Events](https://docs.swedenconnect.se/spring-audit-support/documentation-guide.html).

<a name="metrics"></a>
## 12. Metrics

The libraries record metrics with [Micrometer](https://micrometer.io) from their events. Micrometer is an optional dependency of `oidf-core` and `oidf-trust`, so the application adds it, for example through Spring Boot Actuator. Two listeners record the meters, [FederationClientMetrics](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/metrics/FederationClientMetrics.java) in `oidf-core` for the federation client and the cache stores, and [TrustMetrics](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/metrics/TrustMetrics.java) in `oidf-trust` for trust chains, trust marks and federation resolvers. They are registered with the listeners like any other listener:

```java
listeners.register(new FederationClientMetrics(meterRegistry, null));
listeners.register(new TrustMetrics(meterRegistry));
```

The Spring Boot starter registers both when the application has a `MeterRegistry`, see [Section 10](spring-boot.html#monitoring-and-actuator), [Monitoring and Actuator](spring-boot.html#monitoring-and-actuator), of [The Spring Boot Starter](spring-boot.html).

| Meter | Type | Tags | Recorded for |
| :--- | :--- | :--- | :--- |
| `oidf.federation.calls` | Timer | `endpoint`, `outcome`, `entity` | Every call to a federation service, with its duration. `entity` is set as described in [Section 12.1](#the-entity-tag), [The Entity Tag](#the-entity-tag). |
| `oidf.cache.stale` | Counter | `endpoint` | A cached value given after a failed fetch. |
| `oidf.cache.full` | Counter | - | An in-memory cache store that became full. |
| `oidf.trust-chain.rejected` | Counter | `reason` | A trust chain that is not valid. |
| `oidf.trust-mark.rejected` | Counter | `type` | A trust mark that is not accepted, per trust mark type. |
| `oidf.resolve-response.rejected` | Counter | `resolver` | A resolve response that is rejected, per federation resolver. |

The values of `endpoint` are the endpoints in lower case with `-`, for example `entity-configuration`, `trust-mark-status` and `jwks-uri`. The values of `outcome` are `success`, `error-response` and `unreachable`, and those of `reason` are the reasons of the trust chain event in the same form, for example `untrusted-trust-anchor`.

The calls of the federation client are also measured by Spring's `http.client.requests` when the client is built from Spring Boot's `RestClient.Builder`, see [Section 12](fetching-federation-data.html#the-spring-restclient-implementation), [The Spring RestClient Implementation](fetching-federation-data.html#the-spring-restclient-implementation), of [Fetching Federation Data](fetching-federation-data.html).

<a name="the-entity-tag"></a>
### 12.1. The Entity Tag

A tag whose values are entity identifiers gives one time series per entity, which is too many in a large federation. The entity identifier is therefore a tag only for the calls that an [EntityTagPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/metrics/EntityTagPolicy.java) covers. By default these are the calls to the endpoints of federation services, which are fetch, subordinate listing, trust mark, trust marked entities listing, trust mark status, resolve and historical keys. They reach the Trust Anchors, Intermediate Entities, trust mark issuers and resolvers, which are few. Calls to other endpoints, such as Entity Configurations, `jwks_uri`, `signed_jwks_uri` and metadata documents, mostly reach Relying Parties and OpenID Providers, and have no `entity` tag. Neither has a call made with only a URL, since the entity is not known.

The policy can instead tag no calls, or every call where the entity is known, and it can name entities that are always tagged, for example an OpenID Provider that the application depends on:

```java
final EntityTagPolicy policy = new EntityTagPolicy(EntityTagPolicy.Mode.FEDERATION_SERVICES,
    List.of(new EntityID("https://op.example.com")));
listeners.register(new FederationClientMetrics(meterRegistry, policy));
```

The same policy decides `client.name` of `http.client.requests`, so that both meters show the same entities.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
