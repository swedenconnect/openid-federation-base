![Logo](images/sweden-connect.png)

# Fetching Federation Data

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**The Federation Client**](#the-federation-client)

    1.1. [Creating a Client](#creating-a-client)

2. [**Shortcut Methods**](#shortcut-methods)

3. [**Entity Configurations Hosted Elsewhere**](#entity-configurations-hosted-elsewhere)

4. [**Keys of an Entity Type**](#keys-of-an-entity-type)

5. [**Metadata Outside the Federation**](#metadata-outside-the-federation)

6. [**Client Authentication**](#client-authentication)

7. [**Caching**](#caching)

    7.1. [Cache Modes](#cache-modes)

    7.2. [How Long a Value Is Used](#how-long-a-value-is-used)

    7.3. [Refresh](#refresh)

    7.4. [Failed Fetches](#failed-fetches)

    7.5. [Simultaneous Calls](#simultaneous-calls)

    7.6. [Cache Keys](#cache-keys)

    7.7. [Cache Settings](#cache-settings)

    7.8. [Cache Stores](#cache-stores)

    7.9. [The Spring Cache Store](#the-spring-cache-store)

    7.10. [The Redis Store](#the-redis-store)

    7.11. [Writing a Cache Store](#writing-a-cache-store)

    7.12. [Reading Cached Values Outside the Client](#reading-cached-values-outside-the-client)

8. [**Errors**](#errors)

9. [**Logging the Requests and Responses**](#logging-the-requests-and-responses)

10. [**The java.net.http Implementation**](#the-javanethttp-implementation)

11. [**The Apache HttpClient Implementation**](#the-apache-httpclient-implementation)

12. [**The Spring RestClient Implementation**](#the-spring-restclient-implementation)

13. [**Another HTTP Stack**](#another-http-stack)

<a name="the-federation-client"></a>
## 1. The Federation Client

[FederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/FederationClient.java) has one method for each federation endpoint that [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html) defines, which are the Entity Configuration, fetch, subordinate listing, trust mark, trust marked entities listing, trust mark status, resolve and historical keys. The responses are parsed into the [statement types](reading-and-verifying-statements.html), and the listings into lists of entity identifiers.

The Entity Configuration is fetched from an entity's configuration endpoint (usually `/.well-known/openid-federation`). The other methods take the URL of the endpoint, which is normally read from the federation entity metadata of the entity that publishes it, for example `federation_fetch_endpoint`. An endpoint must use `https`.

```java
final FederationClient client = new HttpClientFederationClient();

final EntityConfigurationJwt superior = client.entityConfiguration(new EntityID("https://im.example.com"));
final Map<String, Object> metadata = superior.getClaimsSet().getMetadata("federation_entity");
final URI fetchEndpoint = URI.create((String) metadata.get("federation_fetch_endpoint"));
final SubordinateStatementJwt statement = client.fetch(fetchEndpoint, new EntityID("https://rp.example.com"));
```

See [Section 2](#shortcut-methods), [Shortcut Methods](#shortcut-methods), for methods that look up the endpoint themselves.

The client checks that a response is what was asked for. It must be possible to parse, a statement must have the right `typ`, and its claims must match the request. An Entity Configuration must be issued by and about the requested entity, a Subordinate Statement and a resolve response must be about the requested subject, and a trust mark must have the requested subject and trust mark type. A response that does not match is an invalid response, and is neither cached nor returned.

These checks only compare the claims with the request. The client does not validate the statements. Signatures, time claims and trust are checked by the caller, with [FederationJwtVerifier](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FederationJwtVerifier.java) or when a trust chain is validated, see [Reading and Verifying Statements](reading-and-verifying-statements.html). A caller that validates a statement makes its own checks of the claims too.

<a name="creating-a-client"></a>
### 1.1. Creating a Client

[FederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/FederationClient.java) is an interface with three implementations, which differ in the HTTP library they use:

- [HttpClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/HttpClientFederationClient.java) – The `HttpClient` of `java.net.http`, see [Section 10](#the-javanethttp-implementation), [The java.net.http Implementation](#the-javanethttp-implementation).
- [ApacheHttpClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/ApacheHttpClientFederationClient.java) – Apache HttpClient 5, see [Section 11](#the-apache-httpclient-implementation), [The Apache HttpClient Implementation](#the-apache-httpclient-implementation).
- [RestClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/client/RestClientFederationClient.java) – Spring's `RestClient`, see [Section 12](#the-spring-restclient-implementation), [The Spring RestClient Implementation](#the-spring-restclient-implementation).

`new HttpClientFederationClient()` and `new ApacheHttpClientFederationClient()` give a client with the default settings and no cache. For other settings, create the client with `builder()`. The builders of all three implementations extend [AbstractFederationClientBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/AbstractFederationClientBuilder.java) and share these settings:

| Settings | Builder methods | Described in |
| :--- | :--- | :--- |
| HTTP | `connectTimeout`, `readTimeout`, `trustStore`, `sslContext`, `hostnameVerification`, `trustAll` | [Section 10](#the-javanethttp-implementation), [The java.net.http Implementation](#the-javanethttp-implementation) |
| Cache | `cacheStore`, `cacheMode`, `defaultTimeToLive`, `jwksTimeToLive`, `metadataTimeToLive`, `refreshFactor`, `refreshPeriod`, `retryDelay` | [Section 7](#caching), [Caching](#caching) |
| Clock | `clockSettings` | [Section 7.7](#cache-settings), [Cache Settings](#cache-settings) |
| Events | `listeners` | [Events and Audit Logging](events.html) |
| Client authentication | `clientAuthentication` | [Section 6](#client-authentication), [Client Authentication](#client-authentication) |

```java
final FederationClient client = HttpClientFederationClient.builder()
    .readTimeout(Duration.ofSeconds(5))
    .cacheStore(new InMemoryCacheStore())
    .listeners(listeners)
    .build();
```

<a name="shortcut-methods"></a>
## 2. Shortcut Methods

The shortcut methods find the endpoint themselves. They have the same names as the methods above, but take the entity that publishes the endpoint instead of a URL:

| Shortcut | Where the endpoint is read from |
| :--- | :--- |
| `fetch(superior, subject)` | The Entity Configuration of the superior. |
| `subordinateListing(entity)` and `subordinateListing(entity, filter)` | The Entity Configuration of the Intermediate Entity or Trust Anchor. |
| `trustMark(issuer, trustMarkType, subject)` | The Entity Configuration of the trust mark issuer. |
| `trustMarkedListing(issuer, trustMarkType, subject)` | The Entity Configuration of the trust mark issuer. |
| `trustMarkStatus(trustMark)` | The Entity Configuration of the issuer of the trust mark, its `iss`. |
| `resolve(resolver, subject, trustAnchors, entityTypes)` | The Entity Configuration of the resolver. |
| `historicalKeys(entity)` | The Entity Configuration of the entity itself. The response's `iss` must be the entity. |

```java
final SubordinateStatementJwt statement =
    client.fetch(new EntityID("https://im.example.com"), new EntityID("https://rp.example.com"));
```

Each shortcut comes in two forms:

- With the `EntityID` of the entity, as above. Its Entity Configuration is fetched, and the endpoint is read from it before it has been validated. That is fine for finding an endpoint, since what comes back is a signed statement that must be validated through a trust chain before it is trusted. But it means that the URL that is called comes from data that has not been checked.
- With the [EntityConfigurationJwt](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/model/EntityConfigurationJwt.java) of the entity. The endpoint is read from the given statement. This form is meant for an Entity Configuration that has been validated, for example when building a trust chain from a Trust Anchor, so that the endpoint comes from trusted metadata.

```java
final EntityConfigurationJwt superior = ...; // validated through its trust chain
final SubordinateStatementJwt statement = client.fetch(superior, new EntityID("https://rp.example.com"));
```

When the client has a cache store, the Entity Configuration that a shortcut looks up is taken from the cache, whatever the cache mode of the call. The mode applies to the request to the endpoint. Without a store, it is fetched every time.

The shortcuts that are given the Entity Configuration of the superior or the trust mark issuer also check that the statement is issued by that entity.

If the entity publishes no usable endpoint, that is, the member is missing from its `federation_entity` metadata or is not an `https` URL, the call fails with the error `NO_ENDPOINT`.

<a name="entity-configurations-hosted-elsewhere"></a>
## 3. Entity Configurations Hosted Elsewhere

A superior can put an `ec_location` in its Subordinate Statement about an entity that does not publish its Entity Configuration at `/.well-known/openid-federation` ([OpenID Federation Entity Configuration Hosting 1.0](https://www.oidc.se/specifications/openid-federation-hosting-1_0.html)). Give it to the client, and the Entity Configuration is fetched from that `https` URL, or read from the data URL:

```java
final EntityConfigurationJwt ec = client.entityConfiguration(subject, ecLocation);
```

Whether it is fetched from `/.well-known/openid-federation` or from an `ec_location`, the `iss` and `sub` of the Entity Configuration must be the entity identifier that was asked for.

<a name="keys-of-an-entity-type"></a>
## 4. Keys of an Entity Type

Besides its Federation Entity Keys, an entity has keys for each Entity Type it acts as, for example the keys an OpenID Provider signs ID tokens with. They are published in the metadata of the Entity Type in one or more of three ways (OpenID Federation 1.0, [Section 5.2.1](https://openid.net/specs/openid-federation-1_0.html#section-5.2.1)):

- `signed_jwks_uri` – The URL of a JWK Set signed with the entity's Federation Entity Keys.
- `jwks` – The JWK Set itself, protected by the trust chain.
- `jwks_uri` – The URL of a JWK Set, protected by TLS only.

These URLs are not federation endpoints. They belong to the Entity Type, such as an OpenID Provider or a Relying Party, and are published in its metadata. `jwks` and `jwks_uri` come from OpenID Connect and OAuth 2.0, and OpenID Federation adds `signed_jwks_uri`.

[JwksResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/JwksResolver.java) gets the keys whichever way they are published. Give it the resolved metadata of the Entity Type and the Federation Entity Keys from the entity's validated Entity Configuration. It returns an [EntityJwks](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/EntityJwks.java) with the keys and where they came from:

```java
final JwksResolver jwksResolver = new JwksResolver(client, null, null);
final EntityJwks keys = jwksResolver.resolve(entityId,
    resolved.getMetadata().getMetadata(EntityType.OPENID_PROVIDER),
    resolved.getTrustChain().getSubjectConfiguration().getJwks());
```

The first of the three that the metadata has is used. If the signed JWK Set cannot be fetched or is not valid, `jwks` is used instead, if the metadata has it. There is never a fallback to `jwks_uri`. A signed JWK Set protects against someone who can change what is sent over TLS, and such a fallback would let that someone choose the keys.

The JWK Sets are fetched by the federation client, which implements [JwksFetcher](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/JwksFetcher.java), so they are cached like the other responses.

When a token arrives with a `kid` that is not among the keys, call `refresh` to get the keys again from their source. This follows key rotation as described in OpenID Connect Core 1.0, Section 10.1.1. So that tokens with made-up key identifiers cannot make the application fetch the keys again and again, a new fetch is made at most once per minimum time, by default 5 minutes. Until then, or if the fetch fails, the current keys are returned.

The peer registry uses a [JwksResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/JwksResolver.java) to put the keys into the metadata of its peers, see [Section 5](peer-registry.html#keys-of-a-peer), [Keys of a Peer](peer-registry.html#keys-of-a-peer), of [The Peer Registry](peer-registry.html).

<a name="metadata-outside-the-federation"></a>
## 5. Metadata Outside the Federation

Some entities publish their metadata as a JSON document outside the federation, for example an OpenID Provider's discovery document at `/.well-known/openid-configuration`. The clients implement [MetadataFetcher](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/MetadataFetcher.java), which fetches and caches such a document. The response must be a JSON object, and nothing else is checked. The caller checks that the metadata belongs to the entity, for example by its `issuer`.

<a name="client-authentication"></a>
## 6. Client Authentication

A federation can allow or require client authentication at its federation endpoints (OpenID Federation 1.0, [Section 8.8](https://openid.net/specs/openid-federation-1_0.html#section-8.8)). An endpoint lists the methods it accepts in its federation entity metadata, for example `federation_fetch_endpoint_auth_methods`. Without it, only unauthenticated requests are accepted.

The client asks a [ClientAuthenticationCallback](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/auth/ClientAuthenticationCallback.java), given to the builder with `clientAuthentication(...)`, whenever an endpoint lists methods other than `none`. The callback is told the endpoint, its URL, the entity whose endpoint is called, the methods the endpoint accepts and the signing algorithms the entity lists in `endpoint_auth_signing_alg_values_supported`. It gives the authentication to send, as HTTP headers and parameters for the body, or declines:

- When it gives an authentication, the request is sent as a POST to the endpoint, with the request parameters and the authentication in the body.
- When it declines and the endpoint also accepts `none`, the request is sent without authentication.
- When it declines and the endpoint requires authentication, the call fails at once with the error `AUTHENTICATION_REQUIRED`, and no request is sent.

The default callback never authenticates. The client knows an endpoint's methods only from the Entity Configuration of the entity that publishes it, so authentication is used by the shortcut methods and the methods that take an Entity Configuration. A call made with only the URL of an endpoint is sent without authentication.

[PrivateKeyJwtAuthentication](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/auth/PrivateKeyJwtAuthentication.java) authenticates with `private_key_jwt` to every endpoint that accepts it. The client assertion is signed with our Federation Entity Keys, with a key that supports one of the algorithms the entity lists if there is one, and otherwise as our Entity Configuration is signed. Its audience is the entity whose endpoint is called, and it is made new for each request.

```java
final FederationClient client = HttpClientFederationClient.builder()
    .clientAuthentication(new PrivateKeyJwtAuthentication(ourEntityId, ourFederationEntityKeys, null, null))
    .build();
```

A federation that also uses other methods is served by a callback of the application's own, which can use `PrivateKeyJwtAuthentication.create(...)` for `private_key_jwt` and give headers for a method such as `client_secret_basic`. Mutual TLS is set up with the `SSLContext` of the client builder, and the callback then only adds `client_id`.

An application that acts as several entities uses one client, and gets a client that authenticates as each entity with `withClientAuthentication(callback)`. That client shares the cache, the listeners and the HTTP client of the first one. Responses from an endpoint that accepts authentication are cached per entity that the callback authenticates as, so that an answer given to one entity is never given to another. [PrivateKeyJwtAuthentication](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/auth/PrivateKeyJwtAuthentication.java) names its entity. A callback of the application's own names it with `getEntityId()`. If it does not, its responses are cached as for a client without authentication.

<a name="caching"></a>
## 7. Caching

When the client is given a cache store, it caches the responses it fetches. These are Entity Configurations, Subordinate Statements, trust marks, trust mark status responses, resolve responses, historical keys, the responses of the listing endpoints, JWK Sets and metadata documents. Each response is cached on its own, under the URL of its request, until it expires. Without a store, nothing is cached and every call fetches.

```java
final FederationClient client = HttpClientFederationClient.builder()
    .cacheStore(new InMemoryCacheStore())
    .build();
```

Results, such as a resolved entity whose trust chain has been validated, are not cached. They are built again from the cached data. To keep resolved entities between requests, use a peer registry, see [The Peer Registry](peer-registry.html). The cached statements are not verified. Verify a statement with [FederationJwtVerifier](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FederationJwtVerifier.java) before it is used, see [Reading and Verifying Statements](reading-and-verifying-statements.html).

<a name="cache-modes"></a>
### 7.1. Cache Modes

The cache mode decides how a call uses the cache:

| Mode | What a call does |
| :--- | :--- |
| `USE_CACHE` | Returns the cached value. Fetches when there is no valid value, or when the value is due for refresh (see below). |
| `REFRESH` | Always fetches and updates the cache. If the fetch fails, the call fails. |
| `REFRESH_WITH_FALLBACK` | Always fetches and updates the cache. If the fetch fails, the cached value is returned if it is still valid. Otherwise the call fails. |
| `NO_CACHE` | Fetches, and neither reads nor writes the cache. |

When a store is given, all endpoints use `USE_CACHE` unless another mode is set. `cacheMode(CacheMode)` on the builder sets the mode of all endpoints, and `cacheMode(FederationEndpoint, CacheMode)` sets it for one endpoint. A mode other than `NO_CACHE` requires a store, and `build()` fails without one.

```java
final FederationClient client = HttpClientFederationClient.builder()
    .cacheStore(store)
    .cacheMode(FederationEndpoint.RESOLVE, CacheMode.NO_CACHE)
    .build();
```

To use another mode for some calls, `withCacheMode` gives a client with the same cache and HTTP client, where every call uses the given mode:

```java
final EntityConfigurationJwt fresh = client.withCacheMode(CacheMode.REFRESH).entityConfiguration(entityId);
```

<a name="how-long-a-value-is-used"></a>
### 7.2. How Long a Value Is Used

A value is never used after it has expired. The expiration time depends on what was fetched:

| Fetched Object | When it expires |
| :--- | :--- |
| Entity Configuration, Subordinate Statement, resolve response | At its `exp`. |
| Trust mark | At its `exp`. A trust mark without `exp` does not expire. |
| Trust mark status response | At its `exp`. Without `exp`, as a listing. |
| Subordinate listing, trust marked entities listing, historical keys | When `defaultTimeToLive` has passed since the fetch, by default 10 minutes. |
| JWK Set from a `jwks_uri` | When `jwksTimeToLive` has passed since the fetch, by default 1 day. |
| Signed JWK Set from a `signed_jwks_uri` | At its `exp`, or when `jwksTimeToLive` has passed since the fetch, whichever comes first. |
| Metadata fetched as a JSON document, for example a discovery document | When `metadataTimeToLive` has passed since the fetch, by default 1 day. |

Expiry is checked with the clock of the [ClockSettings](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/ClockSettings.java) given to the builder, without clock skew. A statement that has already expired when it is fetched is returned to the caller but not cached.

<a name="refresh"></a>
### 7.3. Refresh

With `USE_CACHE`, a value is fetched again before it expires, so that a new value is in place when the old one runs out. A value is due for refresh when a share of its lifetime, `refreshFactor`, has passed. The default is 0.5, half the lifetime.

- For a statement, the lifetime runs from its `iat` to its `exp`. For example, an Entity Configuration with `iat` 12:00 and `exp` 14:00 is refreshed after 13:00, whenever it was fetched.
- For a response without `exp` (a listing, historical keys, or a trust mark status response without `exp`), the lifetime runs from the fetch to the expiration time. For example, a listing fetched at 12:00 is kept until 12:10 and refreshed after 12:05.
- A trust mark without `exp` is refreshed when `refreshPeriod` has passed since the fetch, by default 1 day.

A value is never refreshed sooner than `retryDelay` after it was fetched, by default 60 seconds. This matters for a statement fetched late in its life. Say that an entity signs its Entity Configuration at midnight, valid for 24 hours, and serves the same JWT all day. Fetched at 20:00, its refresh time, 12:00, has already passed. Without the limit, every call would fetch it again. With it, a new fetch is made at most once a minute until the entity signs a new one.

The refresh is made in the call that finds the value due. There is no background thread. If the refresh succeeds, the new value is stored and returned. If it fails, the cached value is returned, since it is still valid, and the error is recorded.

<a name="failed-fetches"></a>
### 7.4. Failed Fetches

When a fetch fails, the error is recorded in the cache entry with a retry time, `retryDelay` after the failure. Until the retry time has passed, `USE_CACHE` makes no new fetch for that entry:

- If the entry has a valid value, the value is returned.
- Otherwise, the call fails at once with the recorded error.

After the retry time, the next call fetches again. An endpoint that does not answer is thus asked at most once per `retryDelay` for each entry on each node. `REFRESH` and `REFRESH_WITH_FALLBACK` always fetch, since the caller has asked for a new value.

An example with the defaults is an Entity Configuration with `iat` 12:00 and `exp` 14:00 that is fetched at 12:00. At 13:05 a call finds it due for refresh, but the entity does not answer. The call returns the cached value, and the error is recorded with the retry time 13:06. Calls before 13:06 return the cached value without fetching. At 13:06 a call fetches again. If the entity is still down at 14:00, the value has expired, and calls fail with the recorded error until the entity answers.

<a name="simultaneous-calls"></a>
### 7.5. Simultaneous Calls

Calls on the same client that need the same entry at the same time share one fetch. Calls on different nodes, sharing a store such as Redis, each fetch on their own.

<a name="cache-keys"></a>
### 7.6. Cache Keys

A response is cached under the URL of its request, with its query parameters. An `ec_location` that is a data URL holds the Entity Configuration itself, so it is read from the URL and neither looked up in nor stored in the cache. A request to an endpoint that accepts client authentication is cached under a key that also holds the entity the client authenticates as, when its callback names it (see [Section 6](#client-authentication), [Client Authentication](#client-authentication)). Otherwise the key is the same as without authentication.

A trust mark status request is a POST with the trust mark in the body, so its URL is the same for all trust marks. Its response is cached under the endpoint, the subject and the trust mark type, for example `https://tmi.example.com/status?sub=https%3A%2F%2Frp.example.com&trust_mark_type=...`. A new trust mark of the same type replaces the entry, so old trust marks leave nothing behind. A cached response is only used if it is about the trust mark that is asked about. Otherwise the status is fetched again.

<a name="cache-settings"></a>
### 7.7. Cache Settings

| Builder method | Default | Meaning |
| :--- | :--- | :--- |
| `cacheStore` | None | The store. Without it, nothing is cached. |
| `clockSettings` | `ClockSettings.defaults()` | The clock for the cache times. |
| `cacheMode` | `USE_CACHE` with a store | The mode of all endpoints, or of one endpoint. |
| `defaultTimeToLive` | 10 minutes | How long a response without `exp` is kept. This applies to listings, historical keys, and trust mark status responses without `exp`. |
| `jwksTimeToLive` | 1 day | How long a JWK Set from a `jwks_uri` or `signed_jwks_uri` is kept, at most. |
| `metadataTimeToLive` | 1 day | How long metadata fetched as a JSON document is kept. |
| `refreshFactor` | 0.5 | The share of the lifetime after which a value is refreshed. |
| `refreshPeriod` | 1 day | When a trust mark without `exp` is refreshed. |
| `retryDelay` | 60 seconds | How long after a failed fetch a new fetch is made, and the shortest time between two fetches of a value. |

The settings are described in [CacheSettings](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/CacheSettings.java).

<a name="cache-stores"></a>
### 7.8. Cache Stores

Fetched federation data is kept in a cache store, an implementation of the interface [CacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/CacheStore.java). The key is a string, the URL of the request that gave the value. An entry, [CacheEntry](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/CacheEntry.java), holds a value, which is a compact JWT or JSON for listings, and its metadata:

- the expiration time of the value, or none if the value does not expire
- the time of the last successful fetch
- the last error, if a fetch has failed, with its time and the time before which no new fetch is made

When a fetch fails, the error is recorded in the entry, so the endpoint is not asked again until a retry delay has passed. If there is no valid value, the entry holds only the error. An entry expires at the later of the expiration time of its value and the retry time of its error. An entry whose value does not expire has no expiration time.

`oidf-core` has an in-memory store, [InMemoryCacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/InMemoryCacheStore.java). It removes an expired entry when the entry is read, and all expired entries when an entry is written, at most once a minute. It holds at most 10 000 entries by default, and another maximum can be given to the constructor. When it is full, it removes expired entries first, and then the entry that was used least recently. It uses no background thread. When it starts dropping entries that have not expired, it logs a warning and publishes an event, see [Events and Audit Logging](events.html).

```java
final CacheStore store = new InMemoryCacheStore(50_000, ClockSettings.defaults());
```

<a name="the-spring-cache-store"></a>
### 7.9. The Spring Cache Store

`oidf-spring` has [SpringCacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/cache/SpringCacheStore.java), which keeps the entries in a cache of Spring's cache support, typically one from the application's `CacheManager`:

```java
final CacheStore store = new SpringCacheStore(cacheManager.getCache("federation"), ClockSettings.defaults());
```

A Spring cache has no time to live per entry, so the store keeps the expiration time in the entry's metadata. An expired entry is treated as missing when it is read, and is removed. Otherwise memory is freed by the settings of the cache, such as its maximum size, so give the cache a size limit.

The entries are put in the cache as they are. A cache that keeps objects in memory, such as Caffeine, returns the same entry on each read, so a value is parsed only once. A cache that serializes what it stores uses Java serialization of the entry, unless it is set up otherwise.

The store's writes are atomic within one store, also when it records a failed fetch. When the cache is shared by several nodes, an entry written by another node at the same moment may be replaced.

<a name="the-redis-store"></a>
### 7.10. The Redis Store

For an application that runs several instances, `oidf-spring` has [RedisCacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/cache/RedisCacheStore.java), which keeps the entries in Redis through Spring Data Redis. Spring Data Redis is an optional dependency of `oidf-spring`, so the application must add it, and a Redis driver such as Lettuce, as dependencies. The store takes a `StringRedisTemplate`, which Spring Boot provides:

```java
final CacheStore store = new RedisCacheStore(stringRedisTemplate, null, ClockSettings.defaults());
```

An entry is stored as the JSON object shown in [Section 7.11](#writing-a-cache-store), [Writing a Cache Store](#writing-a-cache-store), under its cache key with a prefix, `oidf:` by default. Another prefix can be given to the constructor, or an empty one for none. The time to live of the key is the time until the entry expires, so Redis removes it by itself. An entry that does not expire is stored without a time to live.

When a fetch fails, the error is recorded in a Redis transaction, so that a value that another instance writes at the same moment is not replaced. If the entry changes during the transaction, the update is tried again, at most three times.

<a name="writing-a-cache-store"></a>
### 7.11. Writing a Cache Store

To use another cache, implement `get`, `put` and `remove` of [CacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/CacheStore.java). The store should remove entries when they expire. `put` is given the entry with its metadata, so a store on a cache with time to live can use `metadata().expirationTime()` as the time to live of the key. When it is `null`, the entry is kept without a time to live.

`putLastError` records a failed fetch. It keeps the value if it is still valid, and otherwise writes an entry with only the error. Its default implementation reads the entry and writes it back. That is not atomic, so a value written by another thread in between can be replaced by the older one. A store that can update an entry atomically, for example with a Redis transaction, should override it.

A store that only holds strings writes the entry with `CacheEntry.serialize()` and reads it back with `CacheEntry.parse(String)`. The entry is written as a JSON object, with times in seconds since the epoch. `exp` is left out for a value that does not expire:

```json
{
  "value": "eyJ0eXAiOiJlbnRpdHktc3RhdGVtZW50K2p3dCIs...",
  "exp": 1795521600,
  "last_fetched": 1795518000,
  "last_error": {
    "type": "HTTP_STATUS",
    "http_status": 503,
    "message": "Service Unavailable",
    "time": 1795518600,
    "retry_after": 1795518630
  }
}
```

<a name="reading-cached-values-outside-the-client"></a>
### 7.12. Reading Cached Values Outside the Client

The federation client reads and writes the cache itself. To read cached values outside the client, [FederationFetchCache](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/FederationFetchCache.java) caches fetched values of one type in a store and parses them into the statement types when they are read. It has a factory method for each of Entity Configurations, Subordinate Statements, Trust Marks, Trust Mark Status Responses, resolve responses, historical keys and lists of entity identifiers (the responses of the listing endpoints). All of them can share one store.

```java
final FederationFetchCache<EntityConfigurationJwt> cache =
    FederationFetchCache.entityConfigurations(store, clockSettings);

final CachedValue<EntityConfigurationJwt> cached = cache.get(url);
if (cached != null && cached.value() != null) {
  final EntityConfigurationJwt entityConfiguration = cached.value();
}
else if (cached != null && cached.metadata().isWaitingToRetry(clockSettings.now())) {
  // The last fetch failed and the retry delay has not passed
}
```

A value is never used after its expiration time, even if the store still has it. Expiry is checked with the clock of the [ClockSettings](reading-and-verifying-statements.html), without clock skew. A value that cannot be parsed is treated as missing. Signatures are not verified when a value is read. The in-memory store keeps the parsed value, so a value is parsed at most once there.

<a name="errors"></a>
## 8. Errors

A failed call throws a [FederationFetchException](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FederationFetchException.java), whose [FetchError](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FetchError.java) tells why:

- `HTTP_STATUS` – the endpoint answered with another status than 200. The `error` code of an error response (OpenID Federation 1.0, [Section 8.9](https://openid.net/specs/openid-federation-1_0.html#section-8.9)), such as `not_found` or `unsupported_parameter`, is given by `errorCode()`, and the code and `error_description` are in the message.
- `TIMEOUT` and `CONNECTION_ERROR` – the endpoint could not be reached in time, or not at all.
- `NO_ENDPOINT` – a shortcut method found no usable endpoint in the Entity Configuration of the entity.
- `AUTHENTICATION_REQUIRED` – the endpoint requires client authentication, and the callback could not give it. No request was sent.
- `INVALID_RESPONSE` – the response could not be parsed, had the wrong type, was an Entity Configuration of another entity, or the `ec_location` was not an `https` URL or a data URL.

A response with another `Content-Type` than the one given by the specification is used anyway, and this is logged at INFO.

Each call, with its outcome and duration, is also published as an event to the listeners given to the client builder with `listeners(...)`, see [Events and Audit Logging](events.html).

<a name="logging-the-requests-and-responses"></a>
## 9. Logging the Requests and Responses

At DEBUG, the client logs each request with its URL, and the status and duration of each response, together with its use of the cache. At TRACE, it also logs what is sent and received, which is the form parameters of a POST, including a `client_assertion`, and the body of each response. A JWT is shown with its header and payload decoded, and JSON is pretty-printed. Turn on TRACE for `se.swedenconnect.oidf.base.client.AbstractFederationClient` while investigating a problem with a federation service.

<a name="the-javanethttp-implementation"></a>
## 10. The java.net.http Implementation

[HttpClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/HttpClientFederationClient.java) uses the `HttpClient` of `java.net.http`. By default, it has a connect timeout of 5 seconds and a read timeout of 10 seconds, and follows redirects except from `https` to `http`. Other settings are made with its builder:

```java
final FederationClient client = HttpClientFederationClient.builder()
    .connectTimeout(Duration.ofSeconds(3))
    .readTimeout(Duration.ofSeconds(5))
    .trustStore(trustStore)
    .build();
```

The builder sets the timeouts, and the trust store or an `SSLContext`. A proxy is used as the JVM's proxy settings say (`https.proxyHost`, `https.proxyPort`, `http.nonProxyHosts` and the corresponding `http.` properties). For a proxy of its own, the client is given an `HttpClient` that the application has configured. For tests, it can also turn off the check of host names, or trust any server with `trustAll()`. A warning is logged when either is used.

The builder can also be given an `HttpClient` that the application has configured. It is used as it is configured, and only the read timeout is set on each request.

<a name="the-apache-httpclient-implementation"></a>
## 11. The Apache HttpClient Implementation

[ApacheHttpClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/ApacheHttpClientFederationClient.java) uses Apache HttpClient 5. It is an optional dependency of `oidf-core`, so the application must add it:

```xml
<dependency>
  <groupId>org.apache.httpcomponents.client5</groupId>
  <artifactId>httpclient5</artifactId>
</dependency>
```

It has the same defaults and the same builder settings as the `java.net.http` implementation. The builder can also be given a `CloseableHttpClient` that the application has configured. It is then used as it is configured, and no other settings can be given. The client is closed with `close()`, which closes the `CloseableHttpClient` that the builder created, but not one that was given to it.

<a name="the-spring-restclient-implementation"></a>
## 12. The Spring RestClient Implementation

[RestClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/client/RestClientFederationClient.java), in `oidf-spring`, uses Spring's `RestClient`. Its builder sets up the HTTP client the way Spring Boot does, where a `ClientHttpRequestFactoryBuilder` creates it from `HttpClientSettings`. By default these are `ClientHttpRequestFactoryBuilder.detect()`, which picks the HTTP library on the class path, and `HttpClientSettings.defaults()`. In a Spring Boot application, give it the application's own beans, so that the federation client is set up like the application's other HTTP clients:

```java
final FederationClient client = RestClientFederationClient.builder()
    .requestFactoryBuilder(requestFactoryBuilder)
    .httpClientSettings(httpClientSettings)
    .restClientBuilder(restClientBuilder)
    .sslBundle(sslBundles.getBundle("federation"))
    .cacheStore(cacheStore)
    .build();
```

The builder has the same settings as the other implementations, except a proxy, and adds the SSL bundle. Its settings are put on top of the `HttpClientSettings`. These are its timeouts if they are set, its TLS settings, and redirects, which are always followed. A trust store, an `SSLContext` or trust all is turned into an SSL bundle.

A proxy is set up as for any HTTP client in Spring, with the JVM's proxy settings, which Spring applies to all HTTP libraries except Jetty, or on the `ClientHttpRequestFactoryBuilder`.

Some TLS settings cannot be applied to every HTTP library. These are then configured on the `ClientHttpRequestFactoryBuilder` instead:

- Turning off host name verification, which trust all also does, is applied to the HTTP clients of the JDK and Apache HttpClient. Other HTTP libraries, such as Jetty and Reactor Netty, still check host names.
- Reactor Netty cannot use an `SSLContext`, so for Reactor Netty an `SSLContext` and trust all are not applied. Give the TLS settings as a trust store or an SSL bundle.

A setting that is not applied is logged at WARN, and leaves the connection checked more strictly than asked for.

The `RestClient` is built from a `RestClient.Builder`, by default `RestClient.builder()`. In a Spring Boot application, give it the application's builder with `restClientBuilder`, so that Spring Boot's observations, tracing and customizers apply. The builder is copied, and its request factory is replaced by the one described above. Each call is then measured by Spring's `http.client.requests`.

Spring tags `http.client.requests` with the host of the URL as `client.name`, which gives one time series per host, too many in a large federation. The client therefore sets its own observation convention, [FederationClientRequestObservationConvention](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/client/FederationClientRequestObservationConvention.java). It sets `client.name` to the entity identifier for the calls to federation services, and to `oidf-federation-entity` for all other calls. Which calls get the entity identifier is decided by the same `EntityTagPolicy` as for the metrics of the libraries, given with `entityTagPolicy`, see [Section 12.1](events.html#the-entity-tag), [The Entity Tag](events.html#the-entity-tag), of [Events and Audit Logging](events.html). An application that wants the host as `client.name` gives Spring's own convention instead:

```java
final FederationClient client = RestClientFederationClient.builder()
    .restClientBuilder(restClientBuilder)
    .observationConvention(new DefaultClientRequestObservationConvention())
    .build();
```

With the Spring Boot starter, the convention is given by a customizer, see [Section 4](spring-boot.html#the-federation-client), [The Federation Client](spring-boot.html#the-federation-client), of [The Spring Boot Starter](spring-boot.html).

The federation client can also be created with a `RestClient` that the application has configured. It is then used as it is configured, and its observations use the convention of that `RestClient`.

<a name="another-http-stack"></a>
## 13. Another HTTP Stack

To use another HTTP library, extend [AbstractFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/AbstractFederationClient.java) and implement `get` and `postForm`. They make the HTTP call and return the status, the `Content-Type` and the body. They are also given the endpoint and the entity that publishes it, for logging and metrics, which an implementation may ignore. `postForm` also sends the extra headers it is given, which a client authentication may need. A failed call throws an `IOException`, and a timeout is told by a `HttpTimeoutException` or `SocketTimeoutException`, also as a cause. The base class does the rest. For a builder with the same settings as the other implementations, extend [AbstractFederationClientBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/AbstractFederationClientBuilder.java) and create the HTTP client from its settings.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
