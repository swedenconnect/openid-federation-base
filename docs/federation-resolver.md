![Logo](images/sweden-connect.png)

# Using a Federation Resolver

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**Resolving an Entity**](#resolving-an-entity)

2. [**Trusting the Resolver's Keys**](#trusting-the-resolvers-keys)

<a name="resolving-an-entity"></a>
## 1. Resolving an Entity

A federation resolver resolves an entity for you: it builds and validates the trust chain, applies the metadata policies and checks the trust marks, and answers with a signed resolve response (OpenID Federation 1.0, [Section 8.3](https://openid.net/specs/openid-federation-1_0.html#section-8.3)). [FederationResolverClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/FederationResolverClient.java) calls the resolver through the federation client and gives the result as a `ResolvedEntity`, the same type as local resolution.

```java
FederationResolverClient resolverClient = new FederationResolverClient(client, trustManager);

ResolvedEntity entity = resolverClient.resolve(resolverId, entityId, trustAnchorId,
    List.of(EntityType.OPENID_RELYING_PARTY), federation);
```

The resolve endpoint is read from the resolver's Entity Configuration. Each response is checked: its `typ`, its signature with the resolver's keys (see below), that it was not issued in the future and has not expired, that it is issued by the resolver, and that it is about the requested entity. The trust chain, metadata and trust marks of the response are taken on the resolver's word; that is the point of using a resolver.

A resolver that cannot be called, or that answers with an error, gives a `FederationFetchException`, whose `FetchError` holds the HTTP status and the resolver's `error` code. A response that cannot be parsed, for example one with the wrong `typ`, is reported the same way, as an invalid response, and so is a response about another entity, which the federation clients of the library already reject. A response that fails the other checks gives a `FederationValidationException`.

The federation client caches the response until its `exp`, so a second call for the same entity and Trust Anchor is answered from the cache. The `exp` of a response is the time when the entity must be resolved again, and it is what `ResolvedEntity.getExpirationTime()` gives. `getResolveResponse()` gives the signed response itself, for example to log it or pass it on.

There is no fallback to local resolution when the resolver fails. A resolver error, such as an invalid trust chain, would give the same result locally, and an unavailable resolver is covered by the cache until the response expires. An application that wants a fallback can resolve the entity with `EntityResolver`, see [Trust Chains and Local Resolution](trust-chains-and-resolution.html).

<a name="trusting-the-resolvers-keys"></a>
## 2. Trusting the Resolver's Keys

A federation resolver signs its resolve responses with one of its Federation Entity Keys (OpenID Federation 1.0, [Section 8.3.2](https://openid.net/specs/openid-federation-1_0.html#section-8.3.2)). [ResolverTrustManager](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/ResolverTrustManager.java) knows those keys, and handles a resolver changing them. One instance serves any number of resolvers; the resolver is given with each request.

```java
ResolverTrustManager trustManager = new ResolverTrustManager(client, null, null, clockSettings);
```

The keys of a resolver are found in this order:

1. Keys configured for the resolver, given to the constructor as `TrustedEntity` objects.
2. The configured keys of a trusted entity of the `EntityTrust`, when the resolver is one of them. This is the common setup where the Trust Anchor is also the resolver, and no further configuration is needed.
3. Keys from a trust chain for the resolver: the chain in the `trust_chain` header of a response, if it ends at the requested Trust Anchor, or otherwise a chain built to any trusted entity of the `EntityTrust`.

Keys from a trust chain are trusted until the chain expires, after which a new chain is built, so that a key that the federation removes stops being trusted.

When a response is signed with a key that is not known, the resolver may have new keys. For configured keys and trusted entities, the resolver's Entity Configuration is fetched, checked with the known keys, and the new keys are taken from it, as in a key rollover (Section 11.2). Otherwise a new trust chain is built. A key that is still not known makes the response rejected, which is logged at WARN.

`loadKeys` obtains the keys of a resolver right away, instead of at its first response, for example when the application starts. `getFoundKeys()` gives the keys found for each resolver, beyond its configured or trusted keys, with where they came from, for monitoring.

Changed keys, rejected responses and failed calls to the resolver are published as events to the listeners given to the `ResolverTrustManager`, see [Events and Audit Logging](events.html).

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
