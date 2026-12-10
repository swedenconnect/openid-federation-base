![Logo](images/sweden-connect.png)

# The Spring Boot Starter

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

The Spring Boot starter sets up the libraries from the application's configuration. This covers the federation client with its cache, the trust contexts and entity resolution, federation resolvers, the application's own entity and the publishing of its Entity Configuration, peer registries with their background jobs, and actuator support. This page describes how it is used, and every setting under `oidf.`.

## Table of Contents

1. [**Getting Started**](#getting-started)

2. [**The Settings**](#the-settings)

    2.1. [The Clock](#the-clock)

3. [**Named Items and Primary Beans**](#named-items-and-primary-beans)

4. [**The Federation Client**](#the-federation-client)

5. [**Trust Contexts and Resolution**](#trust-contexts-and-resolution)

    5.1. [Trusted entities and their keys](#trusted-entities-and-their-keys)

    5.2. [Resolution](#resolution)

6. [**Federation Resolvers**](#federation-resolvers)

7. [**The Application's Own Entity**](#the-applications-own-entity)

    7.1. [Keys](#keys)

    7.2. [The Entity Configuration](#the-entity-configuration)

    7.3. [Publishing](#publishing)

8. [**Peer Registries**](#peer-registries)

    8.1. [Settings, filter and discovery](#settings-filter-and-discovery)

    8.2. [Configured peers](#configured-peers)

    8.3. [The application's data about a peer](#the-applications-data-about-a-peer)

9. [**Background Jobs**](#background-jobs)

10. [**Monitoring and Actuator**](#monitoring-and-actuator)

11. [**Audit**](#audit)

<a name="getting-started"></a>
## 1. Getting Started

Include the starter:

```xml
<dependency>
  <groupId>se.swedenconnect.oidf.base</groupId>
  <artifactId>oidf-spring-boot-starter</artifactId>
  <version>${oidf-base.version}</version>
</dependency>
```

The starter brings in the [credentials-support](https://docs.swedenconnect.se/credentials-support/) starter, which gives the entity's keys. Spring Data Redis, Spring Boot Actuator and [spring-audit-support](https://docs.swedenconnect.se/spring-audit-support) are optional, and their parts are set up when the application has them.

A Relying Party that trusts one federation, publishes its Entity Configuration and keeps the OpenID Providers it may use, needs little more than this:

```yaml
oidf:
  trust:
    contexts:
      swedenconnect:
        trusted-entities:
          - entity-id: https://fed.swedenconnect.se/trustanchor
            jwks-resource: classpath:ta-jwks.json
  entity:
    entity-id: https://rp.example.com
    keys:
      credentials:
        - bundle: rp-federation
    entity-configuration:
      authority-hints:
        - https://im.example.com
      metadata:
        - entity-type: openid_relying_party
          factory: rpMetadataFactory
      refresh-interval: 1h
    publishing:
      enabled: true
  peers:
    registries:
      ops:
        entity-type: openid_provider
        trust-context: swedenconnect
        discovery:
          listings:
            - entity-id: https://fed.swedenconnect.se/trustanchor
              max-depth: 2
        jobs:
          renew-interval: 10m
          discover-interval: 1h
```

<a name="the-settings"></a>
## 2. The Settings

All settings are bound to one class, [OidfConfigurationProperties](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring-boot-autoconfigure/src/main/java/se/swedenconnect/oidf/base/spring/autoconfigure/OidfConfigurationProperties.java). The defaults are those of the libraries, and the IDE shows them with each setting.

| Property | Description |
| :--- | :--- |
| `oidf.clock.*` | The clock skew, see [Section 2.1](#the-clock), [The Clock](#the-clock). |
| `oidf.client.*` | The federation client and its cache, see [Section 4](#the-federation-client), [The Federation Client](#the-federation-client). |
| `oidf.trust.*` | The trust contexts and the settings of resolution, see [Section 5](#trust-contexts-and-resolution), [Trust Contexts and Resolution](#trust-contexts-and-resolution). |
| `oidf.resolver.*` | The federation resolvers, see [Section 6](#federation-resolvers), [Federation Resolvers](#federation-resolvers). |
| `oidf.entity.*` | The application's own entity, see [Section 7](#the-applications-own-entity), [The Application's Own Entity](#the-applications-own-entity). |
| `oidf.entities.<name>.*` | The application's own entities, when it acts as several entities. Each has the settings of `oidf.entity.*`. It cannot be combined with `oidf.entity`. |
| `oidf.publishing.*` | The publishing of the Entity Configurations of all entities, see [Section 7.3](#publishing), [Publishing](#publishing). |
| `oidf.peers.*` | The peer registries, see [Section 8](#peer-registries), [Peer Registries](#peer-registries). |
| `oidf.monitor.*` | The monitor of the federation services, see [Section 10](#monitoring-and-actuator), [Monitoring and Actuator](#monitoring-and-actuator). |
| `oidf.health.*` | The health settings, see [Section 10](#monitoring-and-actuator), [Monitoring and Actuator](#monitoring-and-actuator). |
| `oidf.metrics.*` | The metrics, see [Section 10](#monitoring-and-actuator), [Monitoring and Actuator](#monitoring-and-actuator). |
| `oidf.audit.*` | The audit events, see [Section 11](#audit), [Audit](#audit). |

The settings are checked when the application starts. A setting that cannot be used stops the startup with a message that names it, for example `oidf.peers.registries.ops.trust-context is 'other', which is not in oidf.trust.contexts`.

Entity Types, metadata and trust mark types are given in lists and as JSON, since Spring Boot removes characters such as `_`, `:` and `/` from map keys. Maps are only used for names that the application chooses, such as trust contexts, entities, peer registries and the cache modes per endpoint.

<a name="the-clock"></a>
### 2.1. The Clock

All time checks use one [ClockSettings](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/ClockSettings.java) bean, see [Section 3.1](reading-and-verifying-statements.html#clock-and-clock-skew), [Clock and Clock Skew](reading-and-verifying-statements.html#clock-and-clock-skew), of [Reading and Verifying Statements](reading-and-verifying-statements.html). It holds the system clock in UTC and the allowed clock skew. It is used for the time claims of statements, trust chains and trust marks, and for the times of the cache. An application can define a `ClockSettings` bean of its own instead, for example with another clock in tests.

| Property | Description | Default value |
| :--- | :--- | :--- |
| `oidf.clock.allowed-skew` | The clock skew allowed in time checks. | 15 seconds |

<a name="named-items-and-primary-beans"></a>
## 3. Named Items and Primary Beans

Trust contexts, entities and peer registries are given by name, and each becomes a bean of its own:

| Bean | Description |
| :--- | :--- |
| `oidf.trust.contexts.<name>` | The [EntityTrust](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/EntityTrust.java) of a trust context. |
| `oidf.entities.<name>` | The application's own entity, a [FederationEntity](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring-boot-autoconfigure/src/main/java/se/swedenconnect/oidf/base/spring/autoconfigure/FederationEntity.java). The entity of `oidf.entity` has the name `default`. |
| `oidf.entities.<name>.keys` | The entity's Federation Entity Keys. |
| `oidf.entities.<name>.provider` | The provider of the entity's Entity Configuration, with publishing. |
| `oidf.entities.<name>.client` | The federation client that authenticates as the entity, with client authentication. |
| `oidf.peers.<name>` | A [PeerRegistry](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerRegistry.java). |
| `oidf.peers.<name>.jobs` | The background jobs of the registry's federation peers. |

Most applications have one of each, and inject it by type. With several of a kind, exactly one must have `primary: true`, and its beans are primary. The others are injected with `@Qualifier` and the bean name, or found by name in the [FederationContextManager](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring-boot-autoconfigure/src/main/java/se/swedenconnect/oidf/base/spring/autoconfigure/FederationContextManager.java):

```java
@Autowired
FederationContextManager manager;

final EntityTrust sandbox = this.manager.getTrustContext("sandbox");
final FederationEntity op = this.manager.getEntity("op");
final PeerRegistry rps = this.manager.getPeerRegistry("rps");
```

<a name="the-federation-client"></a>
## 4. The Federation Client

The starter creates the federation client as a [RestClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/client/RestClientFederationClient.java). It is built from the application's `RestClient.Builder`, `ClientHttpRequestFactoryBuilder` and `HttpClientSettings` when it has them, so that it is set up like the application's other HTTP clients, with their observations and tracing. See [Section 12](fetching-federation-data.html#the-spring-restclient-implementation), [The Spring RestClient Implementation](fetching-federation-data.html#the-spring-restclient-implementation), of [Fetching Federation Data](fetching-federation-data.html). Its calls are measured as `http.client.requests`, or under the name in `management.observations.http.client.requests.name`, with `client.name` as described in [Section 10](#monitoring-and-actuator), [Monitoring and Actuator](#monitoring-and-actuator).

What the settings cannot express is given by a [FederationClientCustomizer](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring-boot-autoconfigure/src/main/java/se/swedenconnect/oidf/base/spring/autoconfigure/core/FederationClientCustomizer.java) bean, which gets the client's builder after the settings have been applied. For example, an application that wants the host as `client.name` gives Spring's own observation convention:

```java
@Bean
FederationClientCustomizer hostAsClientName() {
  return builder -> builder.observationConvention(new DefaultClientRequestObservationConvention());
}
```

| Property | Description | Default value |
| :--- | :--- | :--- |
| `oidf.client.connect-timeout` | The connect timeout of the federation client. | 5 seconds |
| `oidf.client.read-timeout` | The read timeout of the federation client. | 10 seconds |
| `oidf.client.ssl-bundle` | The name of a Spring SSL bundle with the TLS settings of the client, for example a trust store. | The SSL bundle of the application's `HttpClientSettings`, if it has one, otherwise the JVM's default trust store |

The cache of the federation client is described in [Section 7](fetching-federation-data.html#caching), [Caching](fetching-federation-data.html#caching), of [Fetching Federation Data](fetching-federation-data.html). Its settings are under `oidf.client.cache`:

| Property | Description | Default value |
| :--- | :--- | :--- |
| `store` | The cache store, which is `memory`, `redis` with the application's `StringRedisTemplate`, `spring-cache` with a cache of the application's `CacheManager`, `other` for the application's own [CacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/CacheStore.java) bean, or `none`. | `memory` |
| `max-entries` | The most entries the store in memory holds. | 10000 |
| `spring-cache-name` | The name of the Spring cache, for the store `spring-cache`. | `oidf` |
| `redis-key-prefix` | The prefix of the Redis keys, for the store `redis`. | `oidf:` |
| `mode` | The cache mode of all endpoints, which is `use-cache`, `refresh`, `refresh-with-fallback` or `no-cache`. | `use-cache` with a store, `no-cache` without one |
| `modes.<endpoint>` | The cache mode of one endpoint, overriding `mode`. The endpoints are `entity-configuration`, `fetch`, `subordinate-listing`, `trust-mark`, `trust-marked-listing`, `trust-mark-status`, `resolve`, `historical-keys`, `jwks-uri`, `signed-jwks-uri` and `metadata-uri`. | `mode` |
| `default-time-to-live` | How long a response without `exp` is kept. | 10 minutes |
| `jwks-time-to-live` | How long a JWK Set is kept, at most. | 1 day |
| `metadata-time-to-live` | How long metadata fetched as a JSON document is kept. | 1 day |
| `refresh-factor` | The share of a value's lifetime after which it is refreshed. | 0.5 |
| `refresh-period` | How long after a fetch a trust mark without `exp` is refreshed. | 1 day |
| `retry-delay` | How long after a failed fetch a new fetch is made. | 60 seconds |

<a name="trust-contexts-and-resolution"></a>
## 5. Trust Contexts and Resolution

A trust context is the set of entities that are trusted directly, typically Trust Anchors. The contexts are given under `oidf.trust.contexts.<name>`:

| Property | Description | Default value |
| :--- | :--- | :--- |
| `primary` | Whether the context is the primary [EntityTrust](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/EntityTrust.java) bean. Required as `true` on one context when there are several. | `false` |
| `trusted-entities[]` | The entities that are trusted directly, see [Section 5.1](#trusted-entities-and-their-keys), [Trusted entities and their keys](#trusted-entities-and-their-keys). | Required |

<a name="trusted-entities-and-their-keys"></a>
### 5.1. Trusted entities and their keys

A trusted entity, and in the same way a federation resolver and a trust mark owner, is given with its entity identifier and its keys. The keys are a JWK Set, a JWK Set file, or certificates and public keys with their key identifiers. The forms can be combined.

| Property | Description | Default value |
| :--- | :--- | :--- |
| `entity-id` | The entity identifier. | Required |
| `jwks` | The keys as a JWK Set in JSON. | - |
| `jwks-resource` | A file with the keys as a JWK Set. | - |
| `keys[].kid` | The key identifier, which statements signed with the key have in their `kid` header. | Required |
| `keys[].certificate` | The certificate of the key, as the location of a PEM or DER file, or as PEM content. | One of `certificate` and `public-key` |
| `keys[].public-key` | The public key, as the location of a PEM file, or as PEM content. | One of `certificate` and `public-key` |

<a name="resolution"></a>
### 5.2. Resolution

The settings of the entity resolver are under `oidf.trust.resolution`, see [Trust Chains and Local Resolution](trust-chains-and-resolution.html):

| Property | Description | Default value |
| :--- | :--- | :--- |
| `max-path-length` | The maximum number of Intermediates between the subject and the Trust Anchor. | No limit |
| `max-requests` | The maximum number of calls to the federation client in one trust chain build. | 1000 |
| `trust-mark-status.lifetime-limit` | Trust marks that live at least this long, or have no `exp`, get their status checked. | 7 days |
| `trust-mark-status.max-status-age` | How old a checked status may be. | 1 day |
| `trust-mark-fetch[].type` | The type of a trust mark that is fetched from its issuer when an entity is resolved. | Required |
| `trust-mark-fetch[].issuer` | The issuer to ask. | The issuers that the Trust Anchor lists for the type |
| `trust-mark-fetch[].when-presented` | What is done when the entity presents a valid trust mark of the type, which is `keep` or `renew`. | `keep` |
| `additional-trust-mark-issuers[].type` | A trust mark type. | Required |
| `additional-trust-mark-issuers[].issuers[]` | Issuers of the type that are accepted in addition to those that the Trust Anchor lists. | - |

<a name="federation-resolvers"></a>
## 6. Federation Resolvers

The federation resolvers that the application uses are under `oidf.resolver`, see [Using a Federation Resolver](federation-resolver.html):

| Property | Description | Default value |
| :--- | :--- | :--- |
| `resolvers[].entity-id` | The entity identifier of the resolver. | Required |
| `resolvers[].trust-contexts[]` | The names of the trust contexts that the resolver is used in. | - |
| `resolvers[].jwks`, `jwks-resource`, `keys[]` | The keys of the resolver, as for a trusted entity, see [Section 5.1](#trusted-entities-and-their-keys), [Trusted entities and their keys](#trusted-entities-and-their-keys). Without them, the keys are found through the resolver's trust chains, unless it is a trusted entity of the context. | - |
| `load-keys-at-startup` | Whether the keys of the resolvers are obtained when the application starts, instead of at their first response. | `true` |
| `fail-on-startup-error` | Whether the application fails to start when the keys of a resolver cannot be obtained at startup. Otherwise the failure is logged, and the keys are obtained again at the first response. | `false` |

<a name="the-applications-own-entity"></a>
## 7. The Application's Own Entity

`oidf.entity` describes the application's own entity, or `oidf.entities.<name>` each of several, for example an OpenID Provider and a Relying Party under different entity identifiers.

| Property | Description | Default value |
| :--- | :--- | :--- |
| `primary` | Whether the entity's beans are the primary beans of their types. Required as `true` on one entity when there are several. | `false` |
| `entity-id` | The entity identifier. | Required |
| `keys.*` | The Federation Entity Keys, see [Section 7.1](#keys), [Keys](#keys). | Required |
| `client-authentication` | Whether the entity authenticates with `private_key_jwt` at federation endpoints that ask for client authentication. Its client is then the bean `oidf.entities.<name>.client`, and the primary entity's client is the primary [FederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/FederationClient.java). | `false` |
| `entity-configuration.*` | The content of the Entity Configuration and the settings of its signing, see [Section 7.2](#the-entity-configuration), [The Entity Configuration](#the-entity-configuration). | - |
| `publishing.*` | The publishing of the Entity Configuration, see [Section 7.3](#publishing), [Publishing](#publishing). | - |

<a name="keys"></a>
### 7.1. Keys

| Property | Description | Default value |
| :--- | :--- | :--- |
| `keys.credentials[]` | The credentials, each a reference to a credential bundle, a key store entry or PEM files, as described by credentials-support's [PkiCredentialConfigurationProperties](https://docs.swedenconnect.se/credentials-support/). Their metadata, such as `key-id`, `active-from`, `active-to` and `revoked-at`, drives the key rollover, see [Building Statements](building-statements.html). | Required |
| `keys.retired-keys[].kid` | The key identifier of a key that no longer signs and whose private key is not kept. It is published as a historical key. | Required |
| `keys.retired-keys[].certificate` | The certificate of the retired key. | One of `certificate` and `public-key` |
| `keys.retired-keys[].public-key` | The public key of the retired key. | One of `certificate` and `public-key` |
| `keys.retired-keys[].expires-at` | The time the key stopped signing, published as `exp`. | Required |
| `keys.retired-keys[].revoked-at` | The time the key was revoked, if it was. | - |
| `keys.retired-keys[].revocation-reason` | Why the key was revoked, which is `unspecified`, `compromised` or `superseded`. | - |
| `keys.retired-keys-resource` | A JWK Set file with retired keys, each with `kid` and `exp`. | - |
| `keys.allowed-algorithms[]` | The signing algorithms the entity may use, in order of preference. | Any algorithm the keys support |

<a name="the-entity-configuration"></a>
### 7.2. The Entity Configuration

The settings are under `entity-configuration`, see [Publishing the Entity Configuration](publishing-entity-configuration.html):

| Property | Description | Default value |
| :--- | :--- | :--- |
| `authority-hints[]` | The entity identifiers of the entity's superiors. | - |
| `trust-anchor-hints[]` | The entity identifiers of the Trust Anchors the entity trusts. | - |
| `metadata[].entity-type` | An Entity Type, for example `openid_relying_party`. | Required |
| `metadata[].factory` | The name of a [MetadataFactory](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/MetadataFactory.java) bean that gives the metadata of the Entity Type. | One of `factory`, `json` and `json-resource` |
| `metadata[].json` | The metadata as a JSON object. | One of `factory`, `json` and `json-resource` |
| `metadata[].json-resource` | A file with the metadata as a JSON object. | One of `factory`, `json` and `json-resource` |
| `trust-mark-issuers[].type`, `issuers[]` | The issuers of a trust mark type (Trust Anchor only). | - |
| `trust-mark-owners[].type` | A trust mark type whose owner is given (Trust Anchor only). | Required |
| `trust-mark-owners[].entity-id`, `jwks`, `jwks-resource`, `keys[]` | The owner and its keys, as for a trusted entity, see [Section 5.1](#trusted-entities-and-their-keys), [Trusted entities and their keys](#trusted-entities-and-their-keys). | Required |
| `additional-claims[].name` | The name of a claim of the entity's own. | Required |
| `additional-claims[].json` | The value of the claim as JSON, for example a string in quotes, a number or an object. | Required |
| `additional-claims[].critical` | Whether the claim is listed in `crit`. | `false` |
| `lifetime` | The lifetime of a signed Entity Configuration. | 7 days |
| `renewal-factor` | The share of the lifetime after which the Entity Configuration is signed again. | 0.5, when no `renewal-interval` is given |
| `renewal-interval` | The time after which the Entity Configuration is signed again. With `renewal-factor`, the earlier time applies. | - |
| `trust-marks[].issuer` | The issuer of a trust mark that is fetched and included. | Required |
| `trust-marks[].type` | The trust mark type. | Required |
| `trust-marks[].refresh-interval` | The time after a fetch when the trust mark is fetched again. | - |
| `trust-marks[].refresh-factor` | The share of the trust mark's lifetime after which it is fetched again. With `refresh-interval`, the earlier time applies. With neither, the trust mark is fetched again when it has expired. | - |
| `trust-mark-retry-interval` | The time before a failed trust mark fetch is retried. | 5 minutes |
| `refresh-interval` | How often the Entity Configuration is refreshed in the background. The metadata factories are asked again, and when the metadata has changed, the Entity Configuration is signed again. The trust marks and the signing are renewed when due. | No background refresh |

A metadata factory suits protocol metadata whose keys come from elsewhere, such as an OpenID Provider's own keys, while JSON suits Entity Types without keys, such as `federation_entity`.

<a name="publishing"></a>
### 7.3. Publishing

The Entity Configuration is signed at its first request, not when the application starts, since signing may use a hardware security module. It is then served at `/.well-known/openid-federation` below the entity identifier, by a servlet filter placed before Spring Security. An application that serves it from a controller of its own sets `oidf.publishing.register-filter` to `false`, and calls the [EntityConfigurationEndpoint](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationEndpoint.java) bean.

The settings of each entity are under `publishing`:

| Property | Description | Default value |
| :--- | :--- | :--- |
| `enabled` | Whether the Entity Configuration is published. | `false` |
| `path` | The request path, if it is not the one given by the entity identifier, for example behind a reverse proxy. Must start with `/`. | The path of the entity identifier |
| `cache-control` | How the `Cache-Control` header is set for this entity, which is `until-expiration`, `max-age` or `no-store`. | `oidf.publishing.cache-control` |
| `max-age` | The `max-age`, for `cache-control: max-age`. | Required with `max-age` |

The settings for all entities are under `oidf.publishing`:

| Property | Description | Default value |
| :--- | :--- | :--- |
| `register-filter` | Whether the servlet filter that serves the Entity Configurations is registered. | `true` |
| `cache-control` | How the `Cache-Control` header is set. `until-expiration` gives a `max-age` of the time until the Entity Configuration expires, `max-age` gives a fixed `max-age`, and `no-store` gives `no-store`. | `until-expiration` |
| `max-age` | The `max-age`, for `cache-control: max-age`. | Required with `max-age` |

<a name="peer-registries"></a>
## 8. Peer Registries

Each registry under `oidf.peers.registries.<name>` holds the peers of one Entity Type in one trust context, see [The Peer Registry](peer-registry.html):

| Property | Description | Default value |
| :--- | :--- | :--- |
| `primary` | Whether the registry is the primary [PeerRegistry](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerRegistry.java) bean. Required as `true` on one registry when there are several. | `false` |
| `entity-type` | The Entity Type of the peers, for example `openid_provider`. | Required |
| `trust-context` | The name of the trust context in `oidf.trust.contexts` that the peers are resolved in. | Required |
| `trust-anchors[]` | The Trust Anchors to resolve against, in the order of preference. | All trusted entities of the context |
| `resolver` | The entity identifier of a federation resolver in `oidf.resolver.resolvers` that resolves the peers. | The peers are resolved locally |
| `store` | The store of the records, which is `memory`, `redis` with the application's `StringRedisTemplate`, or `other` for the store given by the registry's customizer, see [Section 8.3](#the-applications-data-about-a-peer), [The application's data about a peer](#the-applications-data-about-a-peer). | `memory` |
| `cache-file` | The file where the store in memory saves its records between restarts. | - |
| `redis-key-prefix` | The prefix of the Redis keys, for the store `redis`. | `oidf:peers:<name>:` |
| `settings.*`, `update-strategy.*`, `filter.*`, `discovery.*` | See [Section 8.1](#settings-filter-and-discovery), [Settings, filter and discovery](#settings-filter-and-discovery). | - |
| `jobs.*` | The intervals of the background jobs, see [Section 9](#background-jobs), [Background Jobs](#background-jobs). | - |
| `static-peers[]` | Peers given in the configuration, see [Section 8.2](#configured-peers), [Configured peers](#configured-peers). | - |

<a name="settings-filter-and-discovery"></a>
### 8.1. Settings, filter and discovery

| Property | Description | Default value |
| :--- | :--- | :--- |
| `settings.expiry-threshold` | How long a peer may be used after it has expired, when it cannot be renewed. | 0 |
| `settings.retry-delay` | How long after a failed attempt an expired peer is not resolved again when it is read. | 30 seconds |
| `settings.not-found-time` | How long a not-found record is kept. | 5 minutes |
| `settings.missing-trust-mark-time` | How long a trust mark type that the issuer did not have is not asked for again. | 1 hour |
| `settings.keep-until-expiry` | Whether a held peer that the federation no longer knows is kept until it expires. | `true` |
| `settings.resolve-on-miss` | Whether a peer that is not held is resolved when it is looked up. | `true` |
| `update-strategy.lifetime-factor` | The share of the lifetime of the peer's Entity Configuration that remains when the renewal resolves it again. | 0.5 |
| `update-strategy.interval` | A fixed interval after which the renewal resolves a peer again, instead of the lifetime factor. | - |
| `filter.allow-list[]` | The only peers that are held. | - |
| `filter.block-list[]` | Peers that are never held. | - |
| `filter.trust-mark-groups[].types[]` | Groups of trust mark types, where a peer is held if it has all types of at least one group. | - |
| `filter.trust-chain-through` | An Intermediate or a Trust Anchor that the trust chain of a peer must pass through. | - |
| `discovery.listings[].entity-id` | A Trust Anchor or an Intermediate whose subordinates are listed. | Required |
| `discovery.listings[].max-depth` | How many levels of Intermediates below the entity are listed too. | 0 |
| `discovery.listings[].max-entities` | The limit on the number of entities found. | 10000 |
| `discovery.listings[].max-requests` | The limit on the number of requests. | 1000 |
| `discovery.trust-marked[].issuer` | A trust mark issuer whose trust-marked entities listing is read. | Required |
| `discovery.trust-marked[].type` | The trust mark type. | Required |

All conditions of the filter that are given must hold.

<a name="configured-peers"></a>
### 8.2. Configured peers

A configured peer is one that the application lists itself, for example a peer outside the federation. It is given with its metadata, or with the URL of a document with its metadata, such as an OpenID Provider's discovery document. Its keys come from `jwks` or `jwks_uri` in its metadata. A configured peer has no Federation Entity Keys, so a `signed_jwks_uri` cannot be used.

| Property | Description | Default value |
| :--- | :--- | :--- |
| `static-peers[].entity-id` | The entity identifier of the peer. | Required |
| `static-peers[].metadata[].entity-type` | An Entity Type of the peer. | One of `metadata` and `metadata-uri` |
| `static-peers[].metadata[].json` | The metadata of the Entity Type as a JSON object. | One of `json` and `json-resource` |
| `static-peers[].metadata[].json-resource` | A file with the metadata of the Entity Type as a JSON object. | One of `json` and `json-resource` |
| `static-peers[].metadata-uri` | The URL of the metadata of the registry's Entity Type. Its `issuer` must be the entity identifier. The metadata is fetched when the peer is first read, and again by the job `static-peers`. | One of `metadata` and `metadata-uri` |

<a name="the-applications-data-about-a-peer"></a>
### 8.3. The application's data about a peer

An application often keeps data of its own about each peer, for example the scopes it may ask an OpenID Provider for. The data is a class of the application's that implements the marker interface [PeerData](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerData.java):

```java
public class OpSettings implements PeerData {

  private final List<String> scopes;

  public OpSettings(final List<String> scopes) {
    this.scopes = List.copyOf(scopes);
  }

  public List<String> getScopes() {
    return this.scopes;
  }
}
```

The validator checks each peer when it is resolved or renewed, and creates the data, or rejects the peer:

```java
@Component
public class OpValidator implements PeerValidator {

  @Override
  public PeerValidation validate(final PeerRecord candidate, final PeerRecord previous) {
    final Map<String, Object> metadata = candidate.getMetadata().getMetadata(EntityType.OPENID_PROVIDER);
    final List<String> scopes = this.scopesWeMayUse(metadata);
    return scopes.isEmpty()
        ? PeerValidation.invalid("No usable scopes", null, null)
        : PeerValidation.valid(new OpSettings(scopes));
  }
}
```

When the records are kept in Redis or in a cache file, a codec turns the data into text and back:

```java
public class OpSettingsCodec implements PeerDataCodec {

  @Override
  public String encode(final PeerData data) {
    return String.join(" ", ((OpSettings) data).getScopes());
  }

  @Override
  public PeerData decode(final String text) {
    return new OpSettings(List.of(text.split(" ")));
  }
}
```

The registry is given the validator and the codec by a [PeerRegistryCustomizer](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring-boot-autoconfigure/src/main/java/se/swedenconnect/oidf/base/spring/autoconfigure/peer/PeerRegistryCustomizer.java) bean with the registry's name. It can also give plugins, and the store when the registry has `store: other`:

```java
@Bean
PeerRegistryCustomizer opsCustomizer(final OpValidator validator) {
  return new PeerRegistryCustomizer() {

    @Override
    public String getRegistryName() {
      return "ops";
    }

    @Override
    public PeerValidator getValidator() {
      return validator;
    }

    @Override
    public PeerDataCodec getDataCodec() {
      return new OpSettingsCodec();
    }
  };
}
```

```yaml
oidf:
  peers:
    registries:
      ops:
        entity-type: openid_provider
        trust-context: swedenconnect
        store: redis
```

The application reads the data back as its own class:

```java
@Autowired
PeerRegistry ops;

public List<String> scopes(final EntityID issuer) {
  final PeerRecord op = this.ops.getValid(issuer);
  return op != null ? op.getData(OpSettings.class).getScopes() : List.of();
}
```

A registry without a customizer accepts every peer and has no data. Two customizers for one registry stop the startup, and a customizer whose name matches no registry is logged at WARN and not used.

<a name="background-jobs"></a>
## 9. Background Jobs

The jobs that have an interval run in the background, each at its own interval. A job without an interval is not scheduled.

| Property | Description | Default value |
| :--- | :--- | :--- |
| `oidf.entity.entity-configuration.refresh-interval` | The refresh of the entity's Entity Configuration, see [Section 7.2](#the-entity-configuration), [The Entity Configuration](#the-entity-configuration). | - |
| `oidf.peers.registries.<name>.jobs.renew-interval` | How often the peers that the update strategy finds due are resolved again. | - |
| `oidf.peers.registries.<name>.jobs.discover-interval` | How often the discoveries run. | - |
| `oidf.peers.registries.<name>.jobs.trust-mark-status-interval` | How often the status of the held trust marks is checked. | - |
| `oidf.peers.registries.<name>.jobs.plugins-interval` | How often the plugins are applied again. | - |
| `oidf.peers.registries.<name>.jobs.static-peers-interval` | How often the metadata and keys of the configured peers are renewed. | - |
| `oidf.peers.registries.<name>.jobs.lease-time` | The lease time of the job lock, the longest a job may hold it. | 10 minutes |

The jobs run on the application's `TaskScheduler` if it has exactly one, and otherwise on a single thread of their own. The application does not need to enable Spring scheduling. With the store `redis`, each job of a registry runs on one node at a time. The jobs are described in [Section 7](peer-registry.html#background-jobs), [Background Jobs](peer-registry.html#background-jobs), of [The Peer Registry](peer-registry.html).

<a name="monitoring-and-actuator"></a>
## 10. Monitoring and Actuator

The federation service monitor records the outcome of each call to a federation service, for the health indicator `oidf-federation-services`. Each node keeps the state of the calls it has made itself:

| Property | Description | Default value |
| :--- | :--- | :--- |
| `oidf.monitor.enabled` | Whether the calls are recorded. | `true` |
| `oidf.monitor.store` | The store of the states of the services, which is `memory` or `other` for the application's own [FederationServiceStateStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/monitor/FederationServiceStateStore.java) bean. | `memory` |
| `oidf.health.status-defaults` | Whether the starter adds the health status `WARNING` to the status order as a default, which the application's own `management.endpoint.health.status.order` overrides. | `true` |

When Micrometer is on the class path and the application has a `MeterRegistry`, as it has with Spring Boot Actuator, the starter records the metrics described in [Section 12](events.html#metrics), [Metrics](events.html#metrics), of [Events and Audit Logging](events.html). The same settings decide which calls are tagged with the entity identifier, in `oidf.federation.calls` and as `client.name` in `http.client.requests`:

| Property | Description | Default value |
| :--- | :--- | :--- |
| `oidf.metrics.enabled` | Whether metrics are recorded. | `true` |
| `oidf.metrics.entity-tag` | Which calls are tagged with the entity identifier, which is `federation-services` for the calls to the endpoints of federation services, `all` for every call where the entity is known, or `none`. | `federation-services` |
| `oidf.metrics.entities[]` | Entity identifiers that are always tagged. | - |

With Spring Boot Actuator, the starter adds health indicators. A failure that the application can live with, such as a trust mark that could not be renewed while the current one is valid, is reported with the status `WARNING`, which Spring Boot answers with HTTP 200. Each indicator can be turned off with `management.health.<id>.enabled`.

| Health indicator | Reports | Status |
| :--- | :--- | :--- |
| `oidf-federation-services` | The federation services the application calls, with the latest outcome and call, the failures since the latest success, and the latest failure. | `WARNING` when the latest call to a service failed. |
| `oidf-entity-configuration` | The Entity Configuration of each entity that publishes one, with `iat`, `exp`, the signing key, the published keys, and each trust mark with its issuer, `exp`, last fetch and last failure. Before the first request, the entity is reported as `not-signed-yet`. | `DOWN` when signing has been tried and there is no valid Entity Configuration, and `WARNING` when a trust mark is missing or the latest signing failed. |
| `oidf-resolvers` | Each federation resolver, with whether its keys are configured, the keys found through its trust chains with their source and expiry, and the failures to obtain its keys at startup. | `WARNING` when a resolver without configured keys failed at startup and has no keys found since. |
| `oidf-peers` | Each peer registry, with the number of peers in each state and of retained peers, and the latest run of each job on this node. | `WARNING` when the latest run of a job failed for some peers. |

The `oidf` entry of the info endpoint gives the entities, the trust contexts, the resolvers and the peer registries. The starter also adds two endpoints, which must be exposed like other actuator endpoints:

| Operation | Description |
| :--- | :--- |
| `GET /actuator/oidf-peers` | Lists the peers of every registry. |
| `GET /actuator/oidf-peers/{registry}` | Lists the peers of a registry. |
| `GET /actuator/oidf-peers/{registry}?entityId=...` | Shows one peer that the registry holds. A peer that is not held is not resolved. |
| `POST /actuator/oidf-peers/{registry}` | Resolves the peer in the body (`{"entityId": "..."}`) again, and stores the result. |
| `GET /actuator/oidf-entity-configuration` | Shows the state of the Entity Configuration of each entity that publishes one. |
| `GET /actuator/oidf-entity-configuration/{entity}` | Shows the state of one entity's Entity Configuration. |
| `POST /actuator/oidf-entity-configuration/{entity}` | Renews the entity's Entity Configuration now. The metadata factories are asked again, the trust marks are fetched again, and it is signed again. |

<a name="audit"></a>
## 11. Audit

When [spring-audit-support](https://docs.swedenconnect.se/spring-audit-support) is on the class path, the starter registers the transformers that turn federation events into audit events for the decisions of the peer registries, the Entity Configurations that the application issues, and federation errors. The audit events and their data are described in [Section 11](events.html#audit-logging), [Audit Logging](events.html#audit-logging), of [Events and Audit Logging](events.html). How audit logging is configured in an application, with the application name and the audit repositories, is described in the [spring-audit-support documentation](https://docs.swedenconnect.se/spring-audit-support/configuration.html).

| Property | Description | Default value |
| :--- | :--- | :--- |
| `oidf.audit.enabled` | Whether the federation events are turned into audit events. | `true` |

A single audit type is turned off with spring-audit-support's `audit.repository.exclude-events`, and each transformer can be replaced by a bean of the application's own, see [Section 11.6](events.html#replacing-a-transformer), [Changing What an Event Holds](events.html#replacing-a-transformer), of [Events and Audit Logging](events.html).

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
