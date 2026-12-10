![Logo](images/sweden-connect.png)

# The Peer Registry

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**What the Registry Is**](#what-the-registry-is)

2. [**Peer Records and Their States**](#peer-records-and-their-states)

3. [**Sources**](#sources)

4. [**Federation Peers**](#federation-peers)

    4.1. [Expiry](#expiry)

    4.2. [Trust marks outside resolution](#trust-marks-outside-resolution)

5. [**Keys of a Peer**](#keys-of-a-peer)

6. [**Filters**](#filters)

7. [**Background Jobs**](#background-jobs)

8. [**Peer Stores**](#peer-stores)

<a name="what-the-registry-is"></a>
## 1. What the Registry Is

An OpenID Provider needs to know the Relying Parties it can accept, and a Relying Party the OpenID Providers it can use. Resolving the peer on every request is slow and fails when the federation cannot be reached. The [PeerRegistry](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerRegistry.java) holds the peers of an application, with their effective metadata, their trust mark types, and data of the application's own, and keeps them up to date.

A registry holds the peers of one Entity Type, so its federation source and its sources of configured peers must have the same Entity Type. An application that deals with peers of several Entity Types, for example an authorization server with clients and resource servers, uses one registry per type. Each registry has its own federation source, store, jobs and filter, and the stores must keep their records apart, for example with different Redis key prefixes. An entity with several roles is then resolved once per registry, mostly from the cache of the federation client.

The application can keep data of its own about each peer, for example what an OpenID Provider has recorded about a Relying Party itself. The data is a class of the application's that implements the marker interface [PeerData](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerData.java). The validator creates it (see below), and `getData(RpData.class)` of a record gives it back as the application's class. An application with no data of its own simply has none.

```java
final PeerRegistry registry = new PeerRegistry(List.of(federationSource, configuredSource),
    PeerFilter.trustMark("https://ta.example.com/tm/certified"), null);

final PeerRecord peer = registry.getValid(clientId);
if (peer == null) {
  // Not a client we accept.
}
final Map<String, Object> metadata = peer.getMetadata().getMetadata(EntityType.OPENID_RELYING_PARTY);
final RpData data = peer.getData(RpData.class);
```

<a name="peer-records-and-their-states"></a>
## 2. Peer Records and Their States

A [PeerRecord](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerRecord.java) is in one of four states:

- Valid – The peer is accepted by the filters and the validator, and may be used.
- Invalid – The peer is accepted by the filters, but the validator rejected it or its keys could not be obtained, with a reason.
- Rejected – A filter turned the peer away. The record holds only the reason.
- Not found – The federation does not know the peer. The record keeps the registry from asking again for a while.

A valid or invalid federation peer also holds what was downloaded. That is the trust chain, the resolved metadata, the verified trust marks, and the resolve response when a federation resolver was used. A peer that the federation no longer knows may be kept until it expires, and is then marked as retained.

`getTrustMarkTypes()` gives the trust mark types of a peer, which are those of its verified trust marks, and those assigned locally by a plugin or a configured peer. A locally assigned type has no trust mark behind it. A record read from the registry is always current. Trust marks that have expired are removed before the record is returned, so the caller never has to check expiry.

<a name="sources"></a>
## 3. Sources

The registry asks its sources in order, and the first source that knows a peer wins. A source that gives a not-found record does not know the peer, so the next source is asked. Listing all peers gives the union of the sources with the same precedence.

- [FederationPeerSource](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/FederationPeerSource.java) – Peers resolved in the federation, kept in a peer store.
- [StaticPeerSource](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/StaticPeerSource.java) – Peers given in the configuration, for example peers outside the federation. A peer is given with its metadata, or by a URL where its metadata is published, for example the discovery document of an OpenID Provider. The `issuer` of fetched metadata must be the peer's entity identifier. Nothing is fetched when the source is created. The metadata given by a URL is fetched, the keys of a configured peer are resolved, and the validator runs when the peer is read for the first time.
- Other sources – The application implements [PeerSource](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerSource.java), for example on a database.

<a name="federation-peers"></a>
## 4. Federation Peers

The federation source resolves a peer through a [PeerResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/resolve/PeerResolver.java). [LocalPeerResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/resolve/LocalPeerResolver.java) resolves it locally with an [EntityResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/EntityResolver.java), and [ResolverPeerResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/resolve/ResolverPeerResolver.java) asks a federation resolver. A peer resolver tells "the federation does not know this entity" from "it could not be found out". Only the first gives a not-found record, and a failure never changes a record.

```java
final FederationPeerSource federationSource = FederationPeerSource.builder(EntityType.OPENID_RELYING_PARTY,
        entityTrust, new LocalPeerResolver(entityResolver, entityTrust), new JwksResolver(client, null, null),
        new InMemoryPeerStore(null))
    .validator(new RpValidator())
    .plugin(new DisplayNamePlugin())
    .trustMarkCollector(trustMarkCollector)
    .build();
```

When the source has several Trust Anchors, they are tried in the configured order. The next Trust Anchor is asked only when the peer is not found under the one before. A failure stops the search.

A peer that is not held is resolved when it is looked up, unless that is turned off in [FederationPeerSettings](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/FederationPeerSettings.java). Then only peers added by discovery or by `resolve` are held. `resolve` resolves one peer now, with an optional known path from a Trust Anchor down to the peer's superior.

A resolved peer goes through the plugins, the resolution of its keys, the filter and the validator, in that order:

- Plugins ([PeerPlugin](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerPlugin.java)) compute the effective metadata and the locally assigned trust mark types from the downloaded data. A plugin never edits stored data, so its changes are made again at every renewal, while the rest follows the peer's own updates.
- The keys of the peer's Entity Type are resolved from the effective metadata, see [Section 5](#keys-of-a-peer), [Keys of a Peer](#keys-of-a-peer).
- The filter decides whether the peer is held at all. A peer without metadata of the registry's Entity Type is always rejected.
- The validator ([PeerValidator](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerValidator.java)) is the application's check, and the place where it attaches its data. It sees the previous record, so that it can keep data that cannot be fetched again, and may ask for an invalid peer to be checked again at an earlier time.

`updateData` changes a peer's data atomically.

<a name="expiry"></a>
### 4.1. Expiry

A federation peer expires at the `exp` of its own Entity Configuration. The expiry of its trust chain is only a snapshot at resolution. By default a peer is not used after it has expired. A configured threshold lets a peer that cannot be renewed be used that long after it expired.

When a peer is read after it has expired, within the threshold, it is resolved again at once. If that fails, the old record is used, and reads do not try again until a retry delay has passed. A trust mark counts until its own `exp`, with no threshold.

<a name="trust-marks-outside-resolution"></a>
### 4.2. Trust marks outside resolution

`requestTrustMark` fetches a trust mark of a type for a peer from its issuer, for example when a login needs a trust mark that the peer does not present itself. A type the issuer has not issued is remembered for a while. Fetched trust marks are carried over when the peer is renewed, and the renewal job fetches them again when half of their lifetime has passed.

<a name="keys-of-a-peer"></a>
## 5. Keys of a Peer

The registry resolves the keys of the peers' Entity Type, so that the effective metadata can be used as it is, for example to verify a Relying Party's client assertion. The keys are obtained with a [JwksResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/JwksResolver.java) (see [Fetching Federation Data](fetching-federation-data.html)), which the federation source and the sources of configured peers are given. In the effective metadata of the Entity Type, `jwks` is set to the keys, and `jwks_uri` and `signed_jwks_uri` are removed. The metadata as the federation published it is still in the resolved data. `getKeys()` of a record tells how the keys were published, where they were fetched from and when. Metadata that publishes no keys is left as it is.

```java
final PeerRecord peer = registry.getValid(clientId);
final JWKSet keys = peer.getKeys().getKeys();
```

The keys of a federation peer are resolved each time the peer is resolved or renewed, and the cache of the federation client decides when they are fetched again. A `signed_jwks_uri` is verified with the Federation Entity Keys of the peer's Entity Configuration. If the keys cannot be obtained, the keys held before are kept, as long as the metadata still publishes them at the same URL. Otherwise the peer is invalid and is checked again after the retry delay.

A configured peer has no Federation Entity Keys, so its `signed_jwks_uri` cannot be verified. If its metadata also has a `jwks` or a `jwks_uri`, that is used. Otherwise the peer is invalid. The keys of a configured peer are resolved when it is read for the first time. If that fails, or the metadata given by a URL cannot be obtained, the peer is invalid and the next read tries again.

When a token names a `kid` that is not among the keys, `refreshKeys` gets them again and gives the new record. It does not fetch sooner than a minimum time after the keys were obtained, so tokens with made-up key identifiers cannot make the application fetch again and again.

```java
if (!peer.getKeys().hasKey(kid)) {
  peer = registry.refreshKeys(clientId, kid);
}
```

<a name="filters"></a>
## 6. Filters

A [PeerFilter](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerFilter.java) answers yes or no, with a reason for no. Filters are combined with `allOf`, `anyOf` and `not`. The ready-made filters are an allow list, a block list, required trust mark types, and `under`, which accepts a peer whose trust chain passes through a given entity.

```java
final PeerFilter filter = PeerFilter.allOf(
    PeerFilter.blockList(blocked),
    PeerFilter.anyOf(PeerFilter.allowList(approved), PeerFilter.trustMark(CERTIFIED)));
```

The filter runs when a peer is resolved, and again each time a peer is read, so that a stricter rule takes effect at once. Rules that depend on the request, such as the trust marks required for a given `acr`, belong to the application.

<a name="background-jobs"></a>
## 7. Background Jobs

[FederationPeerJobs](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/FederationPeerJobs.java) has the background work of the federation source. It does not run the jobs by itself. The application calls them on a schedule, for example with Spring's `@Scheduled`, or with the scheduler of `oidf-spring` described below.

- `renew` – Resolves again the peers that the update strategy finds due, and removes records that can no longer be used, so that the removal of a peer gives an event. The ready-made strategies renew a peer when a share of its Entity Configuration's lifetime remains (half by default), or at a fixed interval. Trust marks fetched with `requestTrustMark` are fetched again when half of their lifetime has passed.
- `discover` – Runs the discoveries and resolves the entities found that are not held. The ready-made discoveries are a fixed list, a subordinate listing (one level, or recursive with limits), and the trust-marked entities listing, optionally only entities of one Entity Type. When every discovery is complete, held peers that were not found are resolved again. A peer is never removed only because it is not listed.
- `checkTrustMarkStatus` – Checks the status of the held trust marks as the status policy decides, and removes those that are no longer active. A status that cannot be obtained keeps the trust mark until the next check.
- `applyPlugins` – Applies the plugins, the resolution of the keys, the filter and the validator again without resolving, for example after a plugin's configuration has changed.

```java
final FederationPeerJobs jobs = new FederationPeerJobs(federationSource, null,
    List.of(new ListingPeerDiscovery(client, trustAnchorId, null, null, 2, null, null)), null, null, null);

@Scheduled(fixedDelayString = "PT5M")
void renew() {
  log.debug("{}", jobs.renew());
}
```

Each job runs on one node at a time, under the lock of the peer store, and returns a result with counts. A job that finds the lock held by another node returns at once. `getLatestRuns()` gives the result and time of each job's latest run on the node, for monitoring.

The configured peers are not part of these jobs. `renewStaticPeers` of the registry fetches the metadata given by a URL and resolves the keys of the configured peers that have been read again, through the client cache, and runs the validator again. Metadata and keys that cannot be obtained are kept. The application schedules it, for example next to `renew`. Each node holds its own configured peers, so it runs on every node.

A Spring application that does not want to enable Spring scheduling can run the jobs with [FederationJobScheduler](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/scheduling/FederationJobScheduler.java), which runs each job at a fixed delay on the application's `TaskScheduler`, or on a single thread of its own. A job that fails is logged and runs again at the next interval.

```java
final FederationJobScheduler scheduler = new FederationJobScheduler(List.of(
    new FederationJobScheduler.Job("peer-renewal", Duration.ofMinutes(10), jobs::renew),
    new FederationJobScheduler.Job("static-peers", Duration.ofHours(1), registry::renewStaticPeers)), null);
```

<a name="peer-stores"></a>
## 8. Peer Stores

The federation source keeps its records in a [PeerStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/store/PeerStore.java). All writes go through an atomic update, and the store provides the lock of the background jobs.

- [InMemoryPeerStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/store/InMemoryPeerStore.java) – Keeps the records in memory, limits the number of not-found records, and can be backed by a file that is read at startup and written after each background job and when the store is closed.
- [RedisPeerStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/peer/RedisPeerStore.java) in `oidf-spring` – Keeps the records in Redis, for several instances of an application. Each key's time to live is the record's own end plus a margin, so that the renewal normally removes it first. Spring Data Redis is an optional dependency of `oidf-spring`, and must be added by the application.

All writes go through the store's atomic update, which gives the record it replaced together with the new one. The federation source makes the events of the registry from these two records after the change is stored, so a change made on one node gives one event in the whole deployment, see [Events and Audit Logging](events.html). A store written by the application must give the replaced record as it was stored, also when its removal time has passed.

Records are stored as JSON. The application's data is written with a [PeerDataCodec](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerDataCodec.java), which is needed when the records have data and the store saves them outside memory.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
