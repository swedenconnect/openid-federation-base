![Logo](images/sweden-connect.png)

# Trust Chains and Local Resolution

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Building Trust Chains

To trust an entity, a trust chain is built from the entity to a Trust Anchor (OpenID Federation 1.0, [Section 10](https://openid.net/specs/openid-federation-1_0.html#section-10)). A chain starts with the subject's Entity Configuration, continues with a Subordinate Statement from each superior up to the Trust Anchor, and ends with the Trust Anchor's Entity Configuration.

[TrustChainBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/TrustChainBuilder.java) builds the chains for an entity. It fetches everything through a `FederationClient`, so the client's caching applies. What to build is given by [TrustChainBuildOptions](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/TrustChainBuildOptions.java), which require the Trust Anchors that a chain may end at:

```java
TrustChainBuilder builder = new TrustChainBuilder(client);
TrustChainBuildOptions options = TrustChainBuildOptions.of(trustAnchor);

TrustChainBuildResult result = builder.build(entityId, options);
TrustChain chain = result.chains().getFirst();
```

The options are immutable, and each `with` method gives a changed copy, so an application can keep one options object and reuse it.

A build returns all chains it finds, shortest first, since a shorter chain is a natural choice when several are valid (Section 10.3). The chains are not validated: signatures and time claims must be checked before the contents of a chain are used.

### Bottom-up or top-down

A chain can be built in two directions, chosen with `withDirection`:

- Bottom-up (the default) starts with the subject's Entity Configuration and follows its `authority_hints` upward, as described in Section 10.1. A path stops when it reaches one of the Trust Anchors. Bottom-up needs only a few requests per level, but it needs the subject's Entity Configuration at its configuration endpoint, `/.well-known/openid-federation`.
- Top-down starts at each Trust Anchor and goes down through the subordinate listings (Section 8.2), descending into the Intermediates, until the subject is found. The Subordinate Statement about the subject is fetched before the subject's Entity Configuration, which is then read from the `ec_location` of that statement, or from the configuration endpoint. This is what [OpenID Federation Entity Configuration Hosting 1.0](https://www.oidc.se/specifications/openid-federation-hosting-1_0.html) asks for, where an entity's Entity Configuration may be hosted by its superior. The cost is that the whole federation below each Trust Anchor is searched, so that all chains are found. That is one listing per Intermediate, and the statements about the Intermediates.

Use bottom-up unless the federation hosts Entity Configurations. When the host of an entity is known, the entity is found with few requests in either direction, with the hints below.

The Intermediates are found with the `intermediate` filter of the listing endpoint. A server that does not support the filter answers `unsupported_parameter`, and the builder then fetches the Entity Configuration of each subordinate, and treats those that publish a fetch endpoint as Intermediates.

Top-down relies on the caching of the federation client: a second search in the same part of the federation is answered from the cache until the entries expire. The time to live of the subordinate listings therefore decides how soon a change in the federation is seen. See [Caching](caching.html).

### Hints and the subject's Entity Configuration

The options can tell where the subject is:

- `withHostingEntities` gives entities that host the subject's Entity Configuration. Each is used as the subject's immediate superior: its Subordinate Statement about the subject is fetched, the subject's Entity Configuration is read from the `ec_location`, and the chain is built upward from the hosting entity. No listings are needed.
- `withKnownPaths` gives paths from a Trust Anchor down to the subject's immediate superior, for example from a chain built earlier. Only the statements along a path are fetched.

The hints are followed first, whatever the direction. If they give at least one chain, the build stops there, and the result says so (`fromHints`). A hint therefore narrows the build to what it points at. If the chains from the hints turn out not to be valid, build again without the hints. If the hints give no chain, the build goes on in the chosen direction.

A caller that already has the subject's Entity Configuration, for example because the entity sent it, gives it with `withSubjectConfiguration` (Section 10.1). It is then used instead of fetching it, in both directions. It must be the subject's Entity Configuration, and like the other statements of a chain it is not trusted until the chain has been validated.

### Excluded entities

`withExcludedEntities` gives entities that no chain may go through. They are not followed in `authority_hints`, not descended into, and a hint that names one is not used. Unlike the hints, this changes which chains are found.

### Limits and constraints

`withMaxPathLength` sets the maximum number of Intermediates between the subject and the Trust Anchor, 5 by default. It is counted as `max_path_length` in Section 6.2.1.

`withMaxRequests` sets the maximum number of calls to the federation client in one build, 1000 by default. Calls answered from the cache count too. When the limit is reached, the build stops and returns the chains found so far, with `requestLimitReached` set.

The `max_path_length` and `naming_constraints` constraints of the Subordinate Statements (Section 6.2) are checked while building. A path that breaks them cannot give a valid chain, and is given up. Top-down, this means that a branch whose constraints exclude the subject is not searched.

### Failed paths

Paths that break are given up, and the build goes on with the others. Each is described by a [PathFailure](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/PathFailure.java): the entities of the path, the entity where it broke, the reason, and the `FetchError` when a fetch failed. When at least one chain is found, the failures are in the result. When no chain is found, the build throws a `TrustChainException` with the failures. A failure caused by a fetch may be temporary (Section 10.5), and a later build may succeed.

## Metadata Policy

A Subordinate Statement may hold a metadata policy that its superior applies to the metadata of the subordinate (OpenID Federation 1.0, [Section 6.1](https://openid.net/specs/openid-federation-1_0.html#section-6.1)). The policies of all Subordinate Statements in a trust chain are combined, and the combined policy is applied to the metadata in the subject's Entity Configuration.

The `nimbus-addons` module holds metadata policy operators for the Nimbus OAuth 2.0 SDK, in the package [se.swedenconnect.oidf.base.nimbus.policy](https://github.com/swedenconnect/openid-federation-base/tree/main/nimbus-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/policy). They replace the standard operators of the SDK, except `essential`, and are used with the SDK's `MetadataPolicy` class.

### Why the Nimbus operators are replaced

The operators of the Nimbus SDK differ from the specification in several ways:

| Operator | The Nimbus SDK | The operators of `nimbus-addons` |
|---|---|---|
| `value` | Does not accept `null`, which removes the parameter, or arrays of other values than strings. | Accepts all JSON values, including `null`. |
| `one_of` | Accepts strings only. Merging two operators with no common value gives an empty set. | Accepts strings, numbers and booleans. The specification does not list booleans, but they are used in practice, for example `"require_auth_time": { "one_of": [true] }`. Merging two operators with no common value is a policy error. |
| `subset_of` | Removes the parameter when the intersection is empty. With `essential` set to `true` this gives a policy error, where the specification gives an empty array (Table 1 in Section 6.1.3.1.8). | Gives an empty array when the intersection is empty. |
| `add`, `subset_of`, `superset_of` | Accept arrays of strings only. | Accept arrays of strings, numbers and JSON objects. |
| `default` | Does not accept numbers or arrays of other values than strings. | Accepts strings, numbers, booleans and arrays. |

The SDK also checks the combinations of operators in a policy against an earlier draft of the specification, where for example `value` could only be combined with `essential`. The libraries check the combinations of the final specification instead.

The SDK fails on every operator it does not understand. The specification says that such operators are ignored, unless they are listed in the `metadata_policy_crit` claim of the Subordinate Statement.

Finally, the SDK does not handle the `scope` parameter, a string of space-separated values, as an array of strings, which the specification requires (Section 6.1.3.1.8). A policy such as `"scope": { "subset_of": ["openid", "profile"] }` therefore gives a policy error with the SDK.

### Parsing, combining and applying a policy

Parse the policy for one entity type with `MetadataPolicy` from `nimbus-addons`, passing the `metadata_policy_crit` claim of the statement. Operators that are not understood are ignored, unless they are listed there.

```java
MetadataPolicy policy = MetadataPolicy.parse(rpPolicy, metadataPolicyCrit);
```

The class extends the SDK's `MetadataPolicy`. Combine the policies of a trust chain with it, and apply the result, which handles `scope` as an array of strings:

```java
MetadataPolicy combined = MetadataPolicy.combine(policies);
Map<String, Object> metadata = combined.apply(rpMetadata);
```

A policy that cannot be parsed gives a `ParseException`. Operators that cannot be combined or merged, or metadata that does not comply with the policy, give a `PolicyViolationException`.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
