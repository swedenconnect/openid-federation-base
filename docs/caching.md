![Logo](images/sweden-connect.png)

# Caching

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

The libraries cache federation data as it was fetched: Entity Configurations, Subordinate Statements, trust marks, trust mark status responses, resolve responses and the responses of the listing endpoints. Each response is cached on its own, under the URL of its request, until it expires. Results, such as a resolved entity whose trust chain has been validated, are not cached here; they are built again from the cached data.

## Cache Stores

Fetched federation data is kept in a cache store, an implementation of the interface [CacheStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/CacheStore.java). The key is a string, the URL of the request that gave the value. An entry, `CacheEntry`, holds a value, which is a compact JWT or JSON for listings, and its metadata:

- the expiration time of the value
- the time of the last successful fetch
- the last error, if a fetch has failed: the error, its time and the time before which no new fetch is made

When a fetch fails, the error is recorded in the entry, so the endpoint is not asked again until a retry delay has passed. If there is no valid value, the entry holds only the error. An entry expires at the later of the expiration time of its value and the retry time of its error.

`oidf-core` has an in-memory store, `InMemoryCacheStore`. It removes an expired entry when the entry is read, and all expired entries when an entry is written, at most once a minute. It holds at most 10 000 entries by default; another maximum can be given to the constructor. When it is full, it removes expired entries first, and then the entry that was used least recently. It uses no background thread.

```java
CacheStore store = new InMemoryCacheStore(ClockSettings.defaults(), 50_000);
```

## Writing Your Own Store

To use another cache, implement `get`, `put` and `remove` of `CacheStore`. The store should remove entries when they expire. `put` is given the entry with its metadata, so a store on a cache with time to live can use `metadata().expirationTime()` as the time to live of the key.

`putLastError` records a failed fetch. It keeps the value if it is still valid, and otherwise writes an entry with only the error. Its default implementation reads the entry and writes it back. That is not atomic, so a value written by another thread in between can be replaced by the older one. A store that can update an entry atomically, for example with a Redis transaction, should override it.

A store that only holds strings writes the entry with `CacheEntry.serialize()` and reads it back with `CacheEntry.parse(String)`. The entry is written as a JSON object, with times in seconds since the epoch:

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

## Reading Cached Values

[FederationFetchCache](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/cache/FederationFetchCache.java) caches fetched values of one type in a store and parses them into the statement types when they are read. It has a factory method for each type: Entity Configurations, Subordinate Statements, Trust Marks, Trust Mark Status Responses, resolve responses and lists of entity identifiers (the responses of the listing endpoints). All of them can share one store.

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

A value is never used after its expiration time, even if the store still has it. Expiry is checked with the clock of the [ClockSettings](reading-and-verifying-statements.html), without clock skew. A value that cannot be parsed is treated as missing. Signatures are not verified when a value is read, since that is done before a value is cached. The in-memory store keeps the parsed value, so a value is parsed at most once there.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
