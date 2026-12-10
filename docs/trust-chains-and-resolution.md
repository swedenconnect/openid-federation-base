![Logo](images/sweden-connect.png)

# Trust Chains and Local Resolution

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**Building Trust Chains**](#building-trust-chains)

    1.1. [Bottom-up or top-down](#bottom-up-or-top-down)

    1.2. [Hints and the subject's Entity Configuration](#hints-and-the-subjects-entity-configuration)

    1.3. [Excluded entities](#excluded-entities)

    1.4. [Limits and constraints](#limits-and-constraints)

    1.5. [Registration policies](#registration-policies)

    1.6. [Failed paths](#failed-paths)

2. [**Validating Trust Chains**](#validating-trust-chains)

    2.1. [Trusted entities](#trusted-entities)

    2.2. [The validator](#the-validator)

    2.3. [Additional Validation Steps](#additional-validation-steps)

    2.4. [Validating while building](#validating-while-building)

3. [**Resolving Metadata**](#resolving-metadata)

4. [**Trust Marks**](#trust-marks)

    4.1. [Which issuers are accepted](#which-issuers-are-accepted)

    4.2. [When the status is checked](#when-the-status-is-checked)

    4.3. [Trust marks from their issuers](#trust-marks-from-their-issuers)

5. [**Resolving an Entity**](#resolving-an-entity)

6. [**Metadata Policy**](#metadata-policy)

    6.1. [Why the Nimbus operators are replaced](#why-the-nimbus-operators-are-replaced)

    6.2. [Parsing, combining and applying a policy](#parsing-combining-and-applying-a-policy)

<a name="building-trust-chains"></a>
## 1. Building Trust Chains

To trust an entity, a trust chain is built from the entity to a Trust Anchor (OpenID Federation 1.0, [Section 10](https://openid.net/specs/openid-federation-1_0.html#section-10)). A chain starts with the subject's Entity Configuration, continues with a Subordinate Statement from each superior up to the Trust Anchor, and ends with the Trust Anchor's Entity Configuration.

[TrustChainBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/TrustChainBuilder.java) builds the chains for an entity. It fetches everything through a [FederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/FederationClient.java), so the client's caching applies. What to build is given by [TrustChainBuildOptions](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/TrustChainBuildOptions.java), which require the Trust Anchors that a chain may end at:

```java
final TrustChainBuilder builder = new TrustChainBuilder(client);
final TrustChainBuildOptions options = TrustChainBuildOptions.of(trustAnchor);

final TrustChainBuildResult result = builder.build(entityId, options);
final TrustChain chain = result.getChains().getFirst();
```

The options are immutable, and each `with` method gives a changed copy, so an application can keep one options object and reuse it.

A build returns all chains it finds, shortest first, since a shorter chain is a natural choice when several are valid (OpenID Federation 1.0, [Section 10.3](https://openid.net/specs/openid-federation-1_0.html#section-10.3)). The chains are not validated unless the options have a validator (see [Section 2.4](#validating-while-building), [Validating while building](#validating-while-building)). Signatures and time claims must be checked before the contents of a chain are used.

<a name="bottom-up-or-top-down"></a>
### 1.1. Bottom-up or top-down

A chain can be built in two directions, chosen with `withDirection`:

- Bottom-up (the default) starts with the subject's Entity Configuration and follows its `authority_hints` upward, as described in OpenID Federation 1.0, [Section 10.1](https://openid.net/specs/openid-federation-1_0.html#section-10.1). A path stops when it reaches one of the Trust Anchors. Bottom-up needs only a few requests per level, but it needs the subject's Entity Configuration at its configuration endpoint, `/.well-known/openid-federation`.
- Top-down starts at each Trust Anchor and goes down through the subordinate listings (OpenID Federation 1.0, [Section 8.2](https://openid.net/specs/openid-federation-1_0.html#section-8.2)), descending into the Intermediates, until the subject is found. The Subordinate Statement about the subject is fetched before the subject's Entity Configuration, which is then read from the `ec_location` of that statement, or from the configuration endpoint. This is what [OpenID Federation Entity Configuration Hosting 1.0](https://www.oidc.se/specifications/openid-federation-hosting-1_0.html) asks for, where an entity's Entity Configuration may be hosted by its superior. The cost is that the whole federation below each Trust Anchor is searched, so that all chains are found. That is one listing per Intermediate, and the statements about the Intermediates.

Use bottom-up unless the federation hosts Entity Configurations. When the host of an entity is known, the entity is found with few requests in either direction, with the hints below.

The Intermediates are found with the `intermediate` filter of the listing endpoint. A server that does not support the filter answers `unsupported_parameter`, and the builder then fetches the Entity Configuration of each subordinate, and treats those that publish a fetch endpoint as Intermediates.

Top-down relies on the caching of the federation client. A second search in the same part of the federation is answered from the cache until the entries expire. The time to live of the subordinate listings therefore decides how soon a change in the federation is seen. See [Section 7](fetching-federation-data.html#caching), [Caching](fetching-federation-data.html#caching), of [Fetching Federation Data](fetching-federation-data.html).

<a name="hints-and-the-subjects-entity-configuration"></a>
### 1.2. Hints and the subject's Entity Configuration

The options can tell where the subject is:

- `withHostingEntities` gives entities that host the subject's Entity Configuration. Each is used as the subject's immediate superior. Its Subordinate Statement about the subject is fetched, the subject's Entity Configuration is read from the `ec_location`, and the chain is built upward from the hosting entity. No listings are needed.
- `withKnownPaths` gives paths from a Trust Anchor down to the subject's immediate superior, for example from a chain built earlier. Only the statements along a path are fetched.

The hints are followed first, whatever the direction. If they give at least one chain, the build stops there, and the result says so (`isFromHints()`). A hint therefore narrows the build to what it points at. If the chains from the hints turn out not to be valid, build again without the hints. If the hints give no chain, the build goes on in the chosen direction.

A caller that already has the subject's Entity Configuration, for example because the entity sent it, gives it with `withSubjectConfiguration` (OpenID Federation 1.0, [Section 10.1](https://openid.net/specs/openid-federation-1_0.html#section-10.1)). It is then used instead of fetching it, in both directions. It must be the subject's Entity Configuration, and like the other statements of a chain it is not trusted until the chain has been validated.

<a name="excluded-entities"></a>
### 1.3. Excluded entities

`withExcludedEntities` gives entities that no chain may go through. They are not followed in `authority_hints`, not descended into, and a hint that names one is not used. Unlike the hints, this changes which chains are found.

<a name="limits-and-constraints"></a>
### 1.4. Limits and constraints

`withMaxPathLength` sets the maximum number of Intermediates between the subject and the Trust Anchor. There is no limit by default, since the maximum number of requests already bounds the work of a build and an entity already in a path is never followed again. It is counted as `max_path_length` in OpenID Federation 1.0, [Section 6.2.1](https://openid.net/specs/openid-federation-1_0.html#section-6.2.1).

`withMaxRequests` sets the maximum number of calls to the federation client in one build, 1000 by default. Calls answered from the cache count too. When the limit is reached, the build stops and returns the chains found so far, with `isRequestLimitReached()` set.

The `max_path_length` and `naming_constraints` constraints of the Subordinate Statements (OpenID Federation 1.0, [Section 6.2](https://openid.net/specs/openid-federation-1_0.html#section-6.2)), and the `registration_policy` constraint described below, are checked while building. A path that breaks them cannot give a valid chain, and is given up. Top-down, this means that a branch whose constraints exclude the subject is not searched.

<a name="registration-policies"></a>
### 1.5. Registration policies

[OpenID Federation Registration Policy 1.0](https://www.oidc.se/specifications/openid-federation-registration-policy-1_0.html) lets a Trust Anchor or Intermediate require that its subordinates were registered under certain registration policies. The issuer of a Subordinate Statement lists the policies it applied in the statement's `registration_policy` claim, and a superior sets rules in the `registration_policy` constraint:

```json
"constraints": {
  "registration_policy": [
    { "policy": [ "https://example.com/policy/default" ] },
    { "entity_types": [ "openid_relying_party" ], "policy": [ "https://example.com/policy/rp" ] }
  ]
}
```

A rule applies to the Subordinate Statement that holds the constraint and to all Subordinate Statements below it. With `entity_types`, it applies only to statements whose subject has one of the Entity Types. An Intermediate has the Entity Type `federation_entity`, and the subject of the chain the Entity Types of the metadata in its Entity Configuration. A rule is satisfied if the statement's `registration_policy` claim holds at least one of its policies, and all rules that apply must be satisfied.

While building, a statement about an Intermediate is checked as soon as it is fetched, and the statement about the subject once the subject's Entity Configuration is known. The constraint is also checked when metadata is resolved, and by [ConstraintsValidationStep](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/validation/ConstraintsValidationStep.java). A `registration_policy` claim in an Entity Configuration, where it is not allowed, is ignored and logged.

<a name="failed-paths"></a>
### 1.6. Failed paths

Paths that break are given up, and the build goes on with the others. Each is described by a [PathFailure](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/PathFailure.java), which has the entities of the path, the entity where it broke, the reason, and the [FetchError](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FetchError.java) when a fetch failed. When at least one chain is found, the failures are in the result. When no chain is found, the build throws a [TrustChainException](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/TrustChainException.java) with the failures. A failure caused by a fetch may be temporary (OpenID Federation 1.0, [Section 10.5](https://openid.net/specs/openid-federation-1_0.html#section-10.5)), and a later build may succeed.

<a name="validating-trust-chains"></a>
## 2. Validating Trust Chains

A trust chain must be validated before its contents are used (OpenID Federation 1.0, [Section 10.2](https://openid.net/specs/openid-federation-1_0.html#section-10.2)). The validation starts from an entity that is trusted directly, with keys from configuration, and follows the chain down to the subject.

<a name="trusted-entities"></a>
### 2.1. Trusted entities

The trusted entities of one context, for example one federation, are given by an [EntityTrust](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/EntityTrust.java). It has a name, which appears in errors and logs, and holds one or more [TrustedEntity](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/TrustedEntity.java) objects, each an entity identifier with the entity's public keys. A trusted entity is typically a Trust Anchor, but can be any entity that is trusted on its own, such as an Intermediate Entity.

The keys of a trusted entity are given as a JWK Set, as X.509 certificates or as public keys. Statements are verified with the key named by their `kid` header, so a certificate or a public key is given with the `kid` that the entity uses for it. A private key is an error.

```java
final EntityTrust federation = EntityTrust.of("example-federation",
    new TrustedEntity(trustAnchor, trustAnchorJwks),
    TrustedEntity.builder(otherTrustAnchor)
        .certificate("key-2026", otherTrustAnchorCertificate)
        .build());
```

An entity that takes part in several federations has one [EntityTrust](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/EntityTrust.java) for each. [EntityTrust](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/EntityTrust.java) is an interface, and an implementation may give new keys over time, for example after a key rollover of a Trust Anchor.

<a name="the-validator"></a>
### 2.2. The validator

[TrustChainValidator](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/validation/TrustChainValidator.java) validates a chain against an [EntityTrust](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/EntityTrust.java). The validator itself holds no trust, so one validator serves all contexts:

```java
final TrustChainValidator validator = new TrustChainValidator(clockSettings);
validator.validate(chain, federation);
```

The chain must end at one of the trusted entities. The validation runs a list of steps, and the first problem ends it with a [TrustChainValidationException](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/validation/TrustChainValidationException.java) that names the statement and the problem. The default steps run the cheap checks first and the signatures last:

1. The rules for claims that parsing does not check, for example that `crit` is not empty and lists no claims defined by the specification (OpenID Federation 1.0, [Section 13.4](https://openid.net/specs/openid-federation-1_0.html#section-13.4)).
2. Every claim listed in `crit` must be understood. The library understands `ec_location`.
3. The time claims of all statements, then the signatures. The subject's Entity Configuration is checked with its own keys, the last Entity Configuration with the configured keys of the trusted entity and with its own keys, and each statement with the keys in the statement about its issuer. A trusted entity that does not publish the key it signs with is rejected.

The `constraints` of the Subordinate Statements (OpenID Federation 1.0, [Section 6.2](https://openid.net/specs/openid-federation-1_0.html#section-6.2)) are applied when the chain is resolved, not by the default steps. A caller that validates a chain without resolving it, for example a chain received from a resolver, can add [ConstraintsValidationStep](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/validation/ConstraintsValidationStep.java), which checks `max_path_length`, `naming_constraints` and `registration_policy`.

<a name="additional-validation-steps"></a>
### 2.3. Additional Validation Steps

A federation profile may have rules of its own. They are added as steps, which implement [TrustChainValidationStep](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/validation/TrustChainValidationStep.java), typically after the default ones:

```java
final List<TrustChainValidationStep> steps = new ArrayList<>(TrustChainValidator.defaultSteps());
steps.add(new MyProfileStep());
final TrustChainValidator validator = new TrustChainValidator(steps, clockSettings);
```

A step that processes a claim of its own declares it with `understoodClaims()`. The claim may then be listed in `crit`. A claim can only be accepted in `crit` by a step that processes it.

<a name="validating-while-building"></a>
### 2.4. Validating while building

With `withValidation(validator, entityTrust)` in the build options, the builder validates each chain it finds, and only valid chains count as found. An invalid chain is reported as a failed path. This makes hints and the request limit safer. Hints that give only invalid chains do not end the build, and the request limit only cuts a build short after a valid chain has been found.

```java
final TrustChainBuildOptions options = TrustChainBuildOptions.of(federation)
    .withValidation(validator, federation);
```

<a name="resolving-metadata"></a>
## 3. Resolving Metadata

The metadata of a trust chain's subject is its own metadata, adjusted by its superiors (OpenID Federation 1.0, [Section 6.1](https://openid.net/specs/openid-federation-1_0.html#section-6.1)). [MetadataResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/MetadataResolver.java) resolves it for a chain that has been validated:

```java
final ResolvedMetadata resolved = new MetadataResolver().resolve(chain);
final Map<String, Object> rp = resolved.getMetadata(EntityType.OPENID_RELYING_PARTY);
```

The result holds the metadata per Entity Type, as maps. For the Entity Types that have a Nimbus metadata class, the metadata can also be read as that class:

```java
final OIDCProviderMetadata op = resolved.getMetadata(EntityType.OPENID_PROVIDER, OIDCProviderMetadata.class);
```

The class must be the one for the Entity Type, for example `OIDCClientMetadata` for `openid_relying_party`, and parsing fails if a parameter the class requires is missing. Use these objects for reading only, since the Nimbus classes add default values when written as JSON.

Resolution goes through these steps:

1. The `max_path_length`, `naming_constraints` and `registration_policy` constraints of the Subordinate Statements are checked (OpenID Federation 1.0, [Section 6.2](https://openid.net/specs/openid-federation-1_0.html#section-6.2)).
2. The metadata in the subject's Entity Configuration is taken, and the parameters in the `metadata` claim of the Subordinate Statement about the subject override it, for the Entity Types the subject has.
3. Entity Types that an `allowed_entity_types` constraint does not allow are removed, but never `federation_entity` (OpenID Federation 1.0, [Section 6.2.3](https://openid.net/specs/openid-federation-1_0.html#section-6.2.3)). If that leaves no metadata at all, resolution fails. Only `federation_entity` metadata left is a valid result, for example when a federation entity is resolved.
4. The metadata policies of the Subordinate Statements are combined per Entity Type, from the Trust Anchor down, and the result is applied (OpenID Federation 1.0, [Section 6.1.4](https://openid.net/specs/openid-federation-1_0.html#section-6.1.4)). The operators listed in `metadata_policy_crit` in any statement of the chain must be understood wherever they are used in the chain.

A constraint that is not satisfied, a policy that cannot be parsed or combined, or metadata that does not comply with the policy makes the chain invalid, and gives a [MetadataResolutionException](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/MetadataResolutionException.java).

<a name="trust-marks"></a>
## 4. Trust Marks

The trust marks of a resolved entity are those in its Entity Configuration that pass the checks of [TrustMarkCollector](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/TrustMarkCollector.java). For each trust mark:

1. Trust in the issuer is established first, with a trust chain (OpenID Federation 1.0, [Section 7.3](https://openid.net/specs/openid-federation-1_0.html#section-7.3)). The chain is built and validated with the same [EntityTrust](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/EntityTrust.java) as the subject's chain, so the issuer may be under another Trust Anchor of the same context. A chain to the subject's Trust Anchor is preferred.
2. A [TrustMarkIssuerPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/TrustMarkIssuerPolicy.java) decides whether the issuer is accepted.
3. The trust mark is checked as in OpenID Federation 1.0, [Section 7.3](https://openid.net/specs/openid-federation-1_0.html#section-7.3), which covers its subject, type, time claims and signature with the issuer's keys. If the Trust Anchor of the issuer's chain lists an owner for the type in `trust_mark_owners`, the trust mark must have a valid delegation.
4. A [TrustMarkStatusPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/TrustMarkStatusPolicy.java) decides whether the status is checked at the issuer's status endpoint (OpenID Federation 1.0, [Section 8.4](https://openid.net/specs/openid-federation-1_0.html#section-8.4)), which must answer `active`.

A trust mark that fails a check is left out, and the reason is logged at INFO. Trust marks can also be fetched from their issuers instead, see [Section 4.3](#trust-marks-from-their-issuers), [Trust marks from their issuers](#trust-marks-from-their-issuers).

<a name="which-issuers-are-accepted"></a>
### 4.1. Which issuers are accepted

A Trust Anchor can tell which issuers the federation trusts for each trust mark type with `trust_mark_issuers`, but which issuers an application accepts is its own decision. [FederationTrustMarkIssuerPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/FederationTrustMarkIssuerPolicy.java), the default, accepts:

- the issuers listed for the type by the subject's Trust Anchor, or any issuer if the list for the type is empty,
- trust marks issued by the subject's Trust Anchor itself,
- issuers that the application adds per type.

A policy written by the application implements [TrustMarkIssuerPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/TrustMarkIssuerPolicy.java). It gets the Entity Configurations of both the subject's and the issuer's Trust Anchor.

<a name="when-the-status-is-checked"></a>
### 4.2. When the status is checked

The status policy gives, per trust mark, how old a known status may be, judged by the `iat` of the status response, or that the status is not checked. A cached status response is used while it is young enough. Otherwise the issuer is asked again. `Duration.ZERO` asks the issuer every time.

The default, [LifetimeTrustMarkStatusPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/LifetimeTrustMarkStatusPolicy.java), goes by how long a trust mark lives, from its `iat` to its `exp`. A trust mark that lives less than 7 days is not checked, since it soon expires anyway. A trust mark that lives 7 days or longer, or has no expiration time, is checked, accepting a status up to one day old, so that a revocation is seen before the trust mark expires. Both values can be given to its constructor. [TypeTrustMarkStatusPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/TypeTrustMarkStatusPolicy.java) sets this per trust mark type:

```java
final TrustMarkStatusPolicy statusPolicy = TypeTrustMarkStatusPolicy.builder()
    .check("https://example.com/tm/sensitive", Duration.ZERO)
    .noCheck("https://example.com/tm/informative")
    .build();
```

An issuer that publishes no status endpoint is not asked.

<a name="trust-marks-from-their-issuers"></a>
### 4.3. Trust marks from their issuers

The trust marks that the subject presents are always used. In some federations the subject is not expected to present a trust mark. Instead, the party that relies on it asks the issuer. [TrustMarkFetchPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/trustmark/TrustMarkFetchPolicy.java) lists the trust mark types that are also fetched from their issuers, each optionally with the issuer to ask. A type is fetched when the subject presents no valid trust mark of it. When the subject does present one, the entry tells whether it is kept (the default), or renewed by asking the issuer for a newer one. A renewal that fails keeps the presented trust mark.

```java
final TrustMarkFetchPolicy fetchPolicy = new TrustMarkFetchPolicy(List.of(
    new TrustMarkFetchPolicy.Entry("https://example.com/tm/certified", null, WhenPresented.RENEW),
    new TrustMarkFetchPolicy.Entry("https://example.com/tm/open", issuer, null)));
```

An entry without an issuer asks the issuers that the subject's Trust Anchor lists for the type in `trust_mark_issuers`. An entry that names an issuer asks only that one, and accepts it for the type without the issuer policy, for example for a type that anyone may issue. An entry that has no one to ask is a configuration error, which is logged at WARN. Each issuer is asked at its trust mark endpoint (OpenID Federation 1.0, [Section 8.6](https://openid.net/specs/openid-federation-1_0.html#section-8.6)), and the status at its status endpoint, both as published in the issuer's Entity Configuration, like all federation endpoints. The federation client authenticates to them when they require it, see [Section 6](fetching-federation-data.html#client-authentication), [Client Authentication](fetching-federation-data.html#client-authentication), of [Fetching Federation Data](fetching-federation-data.html).

A fetched trust mark is checked like one presented by the subject, except for its status, since it was just issued. An issuer that has no trust mark for the subject answers `not_found`, which is logged at DEBUG, and an issuer that cannot be reached is logged at WARN. In both cases the trust mark is simply absent.

<a name="resolving-an-entity"></a>
## 5. Resolving an Entity

[EntityResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/EntityResolver.java) resolves an entity without a resolver service. It builds and validates the trust chains itself, resolves the metadata and collects the trust marks.

```java
final EntityResolver resolver = EntityResolver.builder(client)
    .clockSettings(clockSettings)
    .trustMarkStatusPolicy(statusPolicy)
    .build();

final ResolvedEntity entity = resolver.resolve(entityId, federation);
```

`new EntityResolver(client)` gives a resolver with all defaults, and the full constructor takes all the settings, where `null` gives the default.

The result, a [ResolvedEntity](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/ResolvedEntity.java), holds the trust chain, the resolved metadata and the valid trust marks. It expires at the earliest expiration time of the chain and the trust marks, the same as a resolve response (OpenID Federation 1.0, [Section 8.3.2](https://openid.net/specs/openid-federation-1_0.html#section-8.3.2)), and must be resolved again by then. The chains are tried shortest first. A chain whose metadata cannot be resolved is not valid, and the next one is tried. When no chain gives a result, a [EntityResolutionException](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/resolution/EntityResolutionException.java) tells why, with the failed paths and the metadata problems.

Build options, for example to build top-down or with hints, are given as a third argument. The chains are always validated with the resolver's validator and the given [EntityTrust](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/EntityTrust.java).

The maximum path length and the maximum number of requests can be set on the resolver with `maxPathLength` and `maxRequests`. `buildOptions(entityTrust)` gives build options with them, which `resolve(entityId, federation)` uses and which a caller with options of its own can start from. The peer registry resolves its peers with these options too.

Everything is fetched through the federation client. With a caching client, a repeated resolution is made from the cached statements and status responses, without network calls, as long as they are valid.

Rejected trust chains and trust marks, failed calls to trust mark issuers and builds without a valid chain are published as events to the listeners given with `listeners(...)`, see [Events and Audit Logging](events.html).

<a name="metadata-policy"></a>
## 6. Metadata Policy

A Subordinate Statement may hold a metadata policy that its superior applies to the metadata of the subordinate (OpenID Federation 1.0, [Section 6.1](https://openid.net/specs/openid-federation-1_0.html#section-6.1)). The policies of all Subordinate Statements in a trust chain are combined, and the combined policy is applied to the metadata in the subject's Entity Configuration.

The `nimbus-oidf-addons` module holds metadata policy operators for the Nimbus OAuth 2.0 SDK, in the package [se.swedenconnect.oidf.base.nimbus.policy](https://github.com/swedenconnect/openid-federation-base/tree/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/policy). They replace the standard operators of the SDK, except `essential`, and are used with the SDK's [MetadataPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/policy/MetadataPolicy.java) class.

<a name="why-the-nimbus-operators-are-replaced"></a>
### 6.1. Why the Nimbus operators are replaced

The operators of the Nimbus SDK differ from the specification in several ways:

| Operator | The Nimbus SDK | The operators of `nimbus-oidf-addons` |
| :--- | :--- | :--- |
| `value` | Does not accept `null`, which removes the parameter, or arrays of other values than strings. | Accepts all JSON values, including `null`. |
| `one_of` | Accepts strings only. Merging two operators with no common value gives an empty set. | Accepts strings, numbers and booleans. The specification does not list booleans, but they are used in practice, for example `"require_auth_time": { "one_of": [true] }`. Merging two operators with no common value is a policy error. |
| `subset_of` | Removes the parameter when the intersection is empty. With `essential` set to `true` this gives a policy error, where the specification gives an empty array (Table 1 in OpenID Federation 1.0, [Section 6.1.3.1.8](https://openid.net/specs/openid-federation-1_0.html#section-6.1.3.1.8)). | Gives an empty array when the intersection is empty. |
| `add`, `subset_of`, `superset_of` | Accept arrays of strings only. | Accept arrays of strings, numbers and JSON objects. |
| `default` | Does not accept numbers or arrays of other values than strings. | Accepts strings, numbers, booleans and arrays. |

The SDK also checks the combinations of operators in a policy against an earlier draft of the specification, where for example `value` could only be combined with `essential`. The libraries check the combinations of the final specification instead.

The SDK fails on every operator it does not understand. The specification says that such operators are ignored, unless they are listed in the `metadata_policy_crit` claim of the Subordinate Statement.

Finally, the SDK does not handle the `scope` parameter, a string of space-separated values, as an array of strings, which the specification requires (OpenID Federation 1.0, [Section 6.1.3.1.8](https://openid.net/specs/openid-federation-1_0.html#section-6.1.3.1.8)). A policy such as `"scope": { "subset_of": ["openid", "profile"] }` therefore gives a policy error with the SDK.

<a name="parsing-combining-and-applying-a-policy"></a>
### 6.2. Parsing, combining and applying a policy

Parse the policy for one entity type with [MetadataPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/policy/MetadataPolicy.java) from `nimbus-oidf-addons`, passing the `metadata_policy_crit` claim of the statement. Operators that are not understood are ignored, unless they are listed there.

```java
final MetadataPolicy policy = MetadataPolicy.parse(rpPolicy, metadataPolicyCrit);
```

The class extends the SDK's [MetadataPolicy](https://github.com/swedenconnect/openid-federation-base/blob/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/policy/MetadataPolicy.java). Combine the policies of a trust chain with it, and apply the result, which handles `scope` as an array of strings:

```java
final MetadataPolicy combined = MetadataPolicy.combine(policies);
final Map<String, Object> metadata = combined.apply(rpMetadata);
```

A policy that cannot be parsed gives a `ParseException`. Operators that cannot be combined or merged, or metadata that does not comply with the policy, give a `PolicyViolationException`.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
