![Logo](images/sweden-connect.png)

# The Peer Registry

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## What the Registry Is

An OpenID Provider needs to know the Relying Parties it can accept, and a Relying Party the OpenID Providers it can use. Resolving the peer on every request is slow and fails when the federation cannot be reached. The [PeerRegistry](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerRegistry.java) holds the peers of an application: their effective metadata, their trust mark types, and data of the application's own, and keeps them up to date.

The registry is generic in the type of the application's data, `D`. An OpenID Provider may keep the keys it fetched from a Relying Party's `jwks_uri`; an application with no data of its own uses `Void`.

```java
PeerRegistry<RpData> registry = new PeerRegistry<>(List.of(federationSource, configuredSource),
    PeerFilter.trustMark("https://ta.example.com/tm/certified"), null);

PeerRecord<RpData> peer = registry.getValid(clientId);
if (peer == null) {
  // Not a client we accept.
}
Map<String, Object> metadata = peer.getMetadata().getMetadata(EntityType.OPENID_RELYING_PARTY);
```

## Peer Records and Their States

A [PeerRecord](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerRecord.java) is in one of four states:

- Valid – The peer is accepted by the filters and the validator, and may be used.
- Invalid – The peer is accepted by the filters, but the validator rejected it, with a reason.
- Rejected – A filter turned the peer away. The record holds only the reason.
- Not found – The federation does not know the peer. The record keeps the registry from asking again for a while.

A valid or invalid federation peer also holds what was downloaded: the trust chain, the resolved metadata, the verified trust marks, and the resolve response when a federation resolver was used. A peer that the federation no longer knows may be kept until it expires, and is then marked as retained.

`getTrustMarkTypes()` gives the trust mark types of a peer: those of its verified trust marks, and those assigned locally by a plugin or a configured peer. A locally assigned type has no trust mark behind it. A record read from the registry is always current: trust marks that have expired are removed before the record is returned, so the caller never has to check expiry.

## Sources

The registry asks its sources in order, and the first source that knows a peer wins. A source that gives a not-found record does not know the peer, so the next source is asked. Listing all peers gives the union of the sources with the same precedence.

- [FederationPeerSource](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/FederationPeerSource.java) – Peers resolved in the federation, kept in a peer store.
- [StaticPeerSource](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/StaticPeerSource.java) – Peers given in the configuration, for example peers outside the federation.
- Your own – Implement [PeerSource](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerSource.java), for example on a database.

## Federation Peers

The federation source resolves a peer through a [PeerResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/resolve/PeerResolver.java): `LocalPeerResolver` resolves it locally with an `EntityResolver`, and `ResolverPeerResolver` asks a federation resolver. A peer resolver tells "the federation does not know this entity" from "it could not be found out". Only the first gives a not-found record; a failure never changes a record.

```java
FederationPeerSource<RpData> federationSource = FederationPeerSource.builder(EntityType.OPENID_RELYING_PARTY,
        entityTrust, new LocalPeerResolver(entityResolver, entityTrust), new InMemoryPeerStore<>(null))
    .validator(new RpValidator())
    .plugin(new DisplayNamePlugin())
    .trustMarkCollector(trustMarkCollector)
    .build();
```

When the source has several Trust Anchors, they are tried in the configured order. The next Trust Anchor is asked only when the peer is not found under the one before; a failure stops the search.

A peer that is not held is resolved when it is looked up, unless that is turned off in [FederationPeerSettings](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/FederationPeerSettings.java); then only peers added by discovery or by `resolve` are held. `resolve` resolves one peer now, with an optional known path from a Trust Anchor down to the peer's superior.

A resolved peer goes through the plugins, the filter and the validator, in that order:

- Plugins ([PeerPlugin](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerPlugin.java)) compute the effective metadata and the locally assigned trust mark types from the downloaded data. A plugin never edits stored data, so its changes are made again at every renewal, while the rest follows the peer's own updates.
- The filter decides whether the peer is held at all. A peer without metadata of the registry's Entity Type is always rejected.
- The validator ([PeerValidator](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerValidator.java)) is the application's check, and the place where it attaches its data. It sees the previous record, so that it can keep data that cannot be fetched again, and may ask for an invalid peer to be checked again at an earlier time.

`updateData` changes a peer's data atomically, for example after new keys have been fetched.

### Expiry

A federation peer expires at the `exp` of its own Entity Configuration. The expiry of its trust chain is only a snapshot at resolution. By default a peer is not used after it has expired. A configured threshold lets a peer that cannot be renewed be used that long after it expired.

When a peer is read after it has expired, within the threshold, it is resolved again at once. If that fails, the old record is used, and reads do not try again until a retry delay has passed. A trust mark counts until its own `exp`, with no threshold.

### Trust marks outside resolution

`requestTrustMark` fetches a trust mark of a type for a peer from its issuer, for example when a login needs a trust mark that the peer does not present itself. A type the issuer has not issued is remembered for a while. Fetched trust marks are carried over when the peer is renewed, and the renewal job fetches them again when half of their lifetime has passed.

## Filters

A [PeerFilter](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerFilter.java) answers yes or no, with a reason for no. Filters are combined with `allOf`, `anyOf` and `not`. The ready-made filters are an allow list, a block list, required trust mark types, and `under`, which accepts a peer whose trust chain passes through a given entity.

```java
PeerFilter filter = PeerFilter.allOf(
    PeerFilter.blockList(blocked),
    PeerFilter.anyOf(PeerFilter.allowList(approved), PeerFilter.trustMark(CERTIFIED)));
```

The filter runs when a peer is resolved, and again each time a peer is read, so that a stricter rule takes effect at once. Rules that depend on the request, such as the trust marks required for a given `acr`, belong to the application.

## Background Jobs

[FederationPeerJobs](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/FederationPeerJobs.java) has the background work of the federation source. The libraries start no threads; the application schedules the jobs.

- `renew` – Resolves again the peers that the update strategy finds due, and removes records that can no longer be used. The ready-made strategies renew a peer when a share of its Entity Configuration's lifetime remains (half by default), or at a fixed interval. Trust marks fetched with `requestTrustMark` are fetched again when half of their lifetime has passed.
- `discover` – Runs the discoveries and resolves the entities found that are not held. The ready-made discoveries are a fixed list, a subordinate listing (one level, or recursive with limits), and the trust-marked entities listing, optionally only entities of one Entity Type. When every discovery is complete, held peers that were not found are resolved again; a peer is never removed only because it is not listed.
- `checkTrustMarkStatus` – Checks the status of the held trust marks as the status policy decides, and removes those that are no longer active. A status that cannot be obtained keeps the trust mark until the next check.
- `applyPlugins` – Applies the plugins, the filter and the validator again without resolving, for example after a plugin's configuration has changed.

```java
FederationPeerJobs<RpData> jobs = new FederationPeerJobs<>(federationSource, null,
    List.of(new ListingPeerDiscovery(client, trustAnchorId, null, null, 2, null, null)), null, null, null);

@Scheduled(fixedDelayString = "PT5M")
void renew() {
  log.debug("{}", jobs.renew());
}
```

Each job runs on one node at a time, under the lock of the peer store, and returns a result with counts. A job that finds the lock held by another node returns at once.

## Peer Stores

The federation source keeps its records in a [PeerStore](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/store/PeerStore.java). All writes go through an atomic update, and the store provides the lock of the background jobs.

- `InMemoryPeerStore` – Keeps the records in memory, limits the number of not-found records, and can be backed by a file that is read at startup and written after each background job and when the store is closed.
- `RedisPeerStore` in `oidf-spring` – Keeps the records in Redis, for several instances of an application. Each key's time to live is the record's own end plus a margin, so that the renewal normally removes it first. Spring Data Redis and `oidf-trust` are optional dependencies of `oidf-spring`, and must be added by the application.

Records are stored as JSON. The application's data is written with a [PeerDataCodec](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/peer/PeerDataCodec.java), which is needed when the records have data and the store saves them outside memory.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
