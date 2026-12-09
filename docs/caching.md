![Logo](images/sweden-connect.png)

# Caching

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

The libraries cache federation data as it was fetched: Entity Configurations, Subordinate Statements, trust marks, trust mark status responses, resolve responses, historical keys and the responses of the listing endpoints. Each response is cached on its own, under the URL of its request, until it expires. Results, such as a resolved entity whose trust chain has been validated, are not cached here; they are built again from the cached data.

The cached statements are not verified. Verify a statement with `FederationJwtVerifier` when you use it, see [Reading and Verifying Statements](reading-and-verifying-statements.html).

## Table of Contents

1. [**Caching in the Federation Client**](#caching-in-the-federation-client)

    1.1. [Cache Modes](#cache-modes)

    1.2. [How Long a Value Is Used](#how-long-a-value-is-used)

    1.3. [Refresh](#refresh)

    1.4. [Failed Fetches](#failed-fetches)

    1.5. [Simultaneous Calls](#simultaneous-calls)

    1.6. [Cache Keys](#cache-keys)

    1.7. [Settings](#settings)

2. [**Cache Stores**](#cache-stores)

    2.1. [The Spring Cache Store](#the-spring-cache-store)

    2.2. [The Redis Store](#the-redis-store)

3. [**Writing Your Own Store**](#writing-your-own-store)

4. [**Reading Cached Values Yourself**](#reading-cached-values-yourself)

<a name="caching-in-the-federation-client"></a>
## 1. Caching in the Federation Client

The [federation client](fetching-federation-data.html) caches its responses when it is given a cache store. Without a store, nothing is cached and every call fetches.

```java
FederationClient client = HttpClientFederationClient.builder()
    .cacheStore(new InMemoryCacheStore())
    .build();
```

<a name="cache-modes"></a>
### 1.1. Cache Modes

The cache mode decides how a call uses the cache:

| Mode | What a call does |
|---|---|
| `USE_CACHE` | Returns the cached value. Fetches when there is no valid value, or when the value is due for refresh (see below). |
| `REFRESH` | Always fetches and updates the cache. If the fetch fails, the call fails. |
| `REFRESH_WITH_FALLBACK` | Always fetches and updates the cache. If the fetch fails, the cached value is returned if it is still valid; otherwise the call fails. |
| `NO_CACHE` | Fetches, and neither reads nor writes the cache. |

When a store is given, all endpoints use `USE_CACHE` unless another mode is set. `cacheMode(CacheMode)` on the builder sets the mode of all endpoints, and `cacheMode(FederationEndpoint, CacheMode)` sets it for one endpoint. A mode other than `NO_CACHE` requires a store, and `build()` fails without one.

```java
FederationClient client = HttpClientFederationClient.builder()
    .cacheStore(store)
    .cacheMode(FederationEndpoint.RESOLVE, CacheMode.NO_CACHE)
    .build();
```

To use another mode for some calls, `withCacheMode` gives a client with the same cache and HTTP client, where every call uses the given mode:

```java
EntityConfigurationJwt fresh = client.withCacheMode(CacheMode.REFRESH).entityConfiguration(entityId);
```

<a name="how-long-a-value-is-used"></a>
### 1.2. How Long a Value Is Used

A value is never used after it has expired. The expiration time depends on what was fetched:

| Response | Expires at |
|---|---|
| Entity Configuration, Subordinate Statement, resolve response | its `exp` |
| Trust mark | its `exp`; a trust mark without `exp` does not expire |
| Trust mark status response | its `exp`; without `exp`, as below |
| Subordinate listing, trust marked entities listing, historical keys | the time of the fetch plus `defaultTimeToLive`, by default 10 minutes |
| JWK Set from a `jwks_uri` | the time of the fetch plus `jwksTimeToLive`, by default 1 day |
| Signed JWK Set from a `signed_jwks_uri` | the earlier of its `exp` and the time of the fetch plus `jwksTimeToLive` |
| Metadata fetched as a JSON document, for example a discovery document | the time of the fetch plus `metadataTimeToLive`, by default 1 day |

Expiry is checked with the clock of the `ClockSettings` given to the builder, without clock skew. A statement that has already expired when it is fetched is returned to the caller but not cached.

<a name="refresh"></a>
### 1.3. Refresh

With `USE_CACHE`, a value is fetched again before it expires, so that a new value is in place when the old one runs out. A value is due for refresh when a share of its lifetime, `refreshFactor`, has passed. The default is 0.5, half the lifetime.

- For a statement, the lifetime runs from its `iat` to its `exp`. Example: an Entity Configuration with `iat` 12:00 and `exp` 14:00 is refreshed after 13:00, whenever it was fetched.
- For a response without `exp` (a listing, historical keys, or a trust mark status response without `exp`), the lifetime runs from the fetch to the expiration time. Example: a listing fetched at 12:00 is kept until 12:10 and refreshed after 12:05.
- A trust mark without `exp` is refreshed when `refreshPeriod` has passed since the fetch, by default 1 day.

A value is never refreshed sooner than `retryDelay` after it was fetched, by default 60 seconds. This matters for a statement fetched late in its life. Example: an entity signs its Entity Configuration at midnight, valid for 24 hours, and serves the same JWT all day. Fetched at 20:00, its refresh time, 12:00, has already passed. Without the limit, every call would fetch it again; with it, a new fetch is made at most once a minute until the entity signs a new one.

The refresh is made in the call that finds the value due; there is no background thread. If the refresh succeeds, the new value is stored and returned. If it fails, the cached value is returned, since it is still valid, and the error is recorded.

<a name="failed-fetches"></a>
### 1.4. Failed Fetches

When a fetch fails, the error is recorded in the cache entry with a retry time, `retryDelay` after the failure. Until the retry time has passed, `USE_CACHE` makes no new fetch for that entry:

- If the entry has a valid value, the value is returned.
- Otherwise, the call fails at once with the recorded error.

After the retry time, the next call fetches again. An endpoint that does not answer is thus asked at most once per `retryDelay` for each entry on each node. `REFRESH` and `REFRESH_WITH_FALLBACK` always fetch, since the caller has asked for a new value.

Example, with the defaults: an Entity Configuration with `iat` 12:00 and `exp` 14:00 is fetched at 12:00. At 13:05 a call finds it due for refresh, but the entity does not answer. The call returns the cached value, and the error is recorded with the retry time 13:06. Calls before 13:06 return the cached value without fetching. At 13:06 a call fetches again. If the entity is still down at 14:00, the value has expired, and calls fail with the recorded error until the entity answers.

<a name="simultaneous-calls"></a>
### 1.5. Simultaneous Calls

Calls on the same client that need the same entry at the same time share one fetch. Calls on different nodes, sharing a store such as Redis, each fetch on their own.

<a name="cache-keys"></a>
### 1.6. Cache Keys

A response is cached under the URL of its request, with its query parameters. An `ec_location` that is a data URL holds the Entity Configuration itself, so it is read from the URL and neither looked up in nor stored in the cache. A request to an endpoint that accepts client authentication is cached under a key that also holds the entity the client authenticates as, when its callback names it (see [Section 6](fetching-federation-data.html#client-authentication), [Client Authentication](fetching-federation-data.html#client-authentication), of [Fetching Federation Data](fetching-federation-data.html)). Otherwise the key is the same as without authentication.

A trust mark status request is a POST with the trust mark in the body, so its URL is the same for all trust marks. Its response is cached under the endpoint, the subject and the trust mark type, for example `https://tmi.example.com/status?sub=https%3A%2F%2Frp.example.com&trust_mark_type=...`. A new trust mark of the same type replaces the entry, so old trust marks leave nothing behind. A cached response is only used if it is about the trust mark that is asked about; otherwise the status is fetched again.

<a name="settings"></a>
### 1.7. Settings

| Builder method | Default | Meaning |
|---|---|---|
| `cacheStore` | none | The store. Without it, nothing is cached. |
| `clockSettings` | `ClockSettings.defaults()` | The clock for the cache times. |
| `cacheMode` | `USE_CACHE` with a store | The mode of all endpoints, or of one endpoint. |
| `defaultTimeToLive` | 10 minutes | How long a response without `exp` is kept: listings, historical keys, and trust mark status responses without `exp`. |
| `jwksTimeToLive` | 1 day | How long a JWK Set from a `jwks_uri` or `signed_jwks_uri` is kept, at most. |
| `metadataTimeToLive` | 1 day | How long metadata fetched as a JSON document is kept. |
| `refreshFactor` | 0.5 | The share of the lifetime after which a value is refreshed. |
| `refreshPeriod` | 1 day | When a trust mark without `exp` is refreshed. |
| `retryDelay` | 60 seconds | How long after a failed fetch a new fetch is made, and the shortest time between two fetches of a value. |

The settings are described in [CacheSettings](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/CacheSettings.java).

<a name="cache-stores"></a>
## 2. Cache Stores

Fetched federation data is kept in a cache store, an implementation of the interface [CacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/CacheStore.java). The key is a string, the URL of the request that gave the value. An entry, `CacheEntry`, holds a value, which is a compact JWT or JSON for listings, and its metadata:

- the expiration time of the value, or none if the value does not expire
- the time of the last successful fetch
- the last error, if a fetch has failed: the error, its time and the time before which no new fetch is made

When a fetch fails, the error is recorded in the entry, so the endpoint is not asked again until a retry delay has passed. If there is no valid value, the entry holds only the error. An entry expires at the later of the expiration time of its value and the retry time of its error. An entry whose value does not expire has no expiration time.

`oidf-core` has an in-memory store, `InMemoryCacheStore`. It removes an expired entry when the entry is read, and all expired entries when an entry is written, at most once a minute. It holds at most 10 000 entries by default; another maximum can be given to the constructor. When it is full, it removes expired entries first, and then the entry that was used least recently. It uses no background thread. When it starts dropping entries that have not expired, it logs a warning and publishes an event, see [Events and Audit Logging](events.html).

```java
CacheStore store = new InMemoryCacheStore(50_000, ClockSettings.defaults());
```

<a name="the-spring-cache-store"></a>
### 2.1. The Spring Cache Store

`oidf-spring` has [SpringCacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/cache/SpringCacheStore.java), which keeps the entries in a cache of Spring's cache support, typically one from the application's `CacheManager`:

```java
CacheStore store = new SpringCacheStore(cacheManager.getCache("federation"), ClockSettings.defaults());
```

A Spring cache has no time to live per entry, so the store keeps the expiration time in the entry's metadata. An expired entry is treated as missing when it is read, and is removed. Otherwise memory is freed by the settings of the cache, such as its maximum size, so give the cache a size limit.

The entries are put in the cache as they are. A cache that keeps objects in memory, such as Caffeine, returns the same entry on each read, so a value is parsed only once. A cache that serializes what it stores uses Java serialization of the entry, unless it is set up otherwise.

The store's writes are atomic within one store, also when it records a failed fetch. When the cache is shared by several nodes, an entry written by another node at the same moment may be replaced.

<a name="the-redis-store"></a>
### 2.2. The Redis Store

For an application that runs several instances, `oidf-spring` has [RedisCacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/cache/RedisCacheStore.java), which keeps the entries in Redis through Spring Data Redis. Spring Data Redis is an optional dependency of `oidf-spring`, so add it, and a Redis driver such as Lettuce, to your application. The store takes a `StringRedisTemplate`, which Spring Boot provides:

```java
CacheStore store = new RedisCacheStore(stringRedisTemplate, null, ClockSettings.defaults());
```

An entry is stored as the JSON object shown in [Section 3](#writing-your-own-store), [Writing Your Own Store](#writing-your-own-store), under its cache key with a prefix, `oidf:` by default. Another prefix can be given to the constructor, or an empty one for none. The time to live of the key is the time until the entry expires, so Redis removes it by itself. An entry that does not expire is stored without a time to live.

When a fetch fails, the error is recorded in a Redis transaction, so that a value that another instance writes at the same moment is not replaced. If the entry changes during the transaction, the update is tried again, at most three times.

<a name="writing-your-own-store"></a>
## 3. Writing Your Own Store

To use another cache, implement `get`, `put` and `remove` of `CacheStore`. The store should remove entries when they expire. `put` is given the entry with its metadata, so a store on a cache with time to live can use `metadata().expirationTime()` as the time to live of the key. When it is `null`, the entry is kept without a time to live.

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

<a name="reading-cached-values-yourself"></a>
## 4. Reading Cached Values Yourself

The federation client reads and writes the cache itself. To read cached values outside the client, [FederationFetchCache](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/FederationFetchCache.java) caches fetched values of one type in a store and parses them into the statement types when they are read. It has a factory method for each type: Entity Configurations, Subordinate Statements, Trust Marks, Trust Mark Status Responses, resolve responses, historical keys and lists of entity identifiers (the responses of the listing endpoints). All of them can share one store.

```java
FederationFetchCache<EntityConfigurationJwt> cache = FederationFetchCache.entityConfigurations(store, clockSettings);

CachedValue<EntityConfigurationJwt> cached = cache.get(url);
if (cached != null && cached.value() != null) {
  EntityConfigurationJwt entityConfiguration = cached.value();
}
else if (cached != null && cached.metadata().isWaitingToRetry(clockSettings.now())) {
  // The last fetch failed and the retry delay has not passed
}
```

A value is never used after its expiration time, even if the store still has it. Expiry is checked with the clock of the [ClockSettings](reading-and-verifying-statements.html), without clock skew. A value that cannot be parsed is treated as missing. Signatures are not verified when a value is read. The in-memory store keeps the parsed value, so a value is parsed at most once there.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
