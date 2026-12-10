![Logo](images/sweden-connect.png)

# Building Statements

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**Federation Entity Keys**](#federation-entity-keys)

2. [**Builders and the Signer**](#builders-and-the-signer)

3. [**Entity Configurations**](#entity-configurations)

    3.1. [Templates](#templates)

    3.2. [Trust Marks from Their Issuers](#trust-marks-from-their-issuers)

    3.3. [Additional Claims](#additional-claims)

4. [**Subordinate Statements**](#subordinate-statements)

5. [**Trust Marks**](#trust-marks)

6. [**Signed JWK Sets**](#signed-jwk-sets)

7. [**Metadata**](#metadata)

<a name="federation-entity-keys"></a>
## 1. Federation Entity Keys

Every statement an entity issues is signed with its Federation Entity Keys (OpenID Federation 1.0, [Section 3.1.1](https://openid.net/specs/openid-federation-1_0.html#section-3.1.1)). These are the keys in the `jwks` claim of its Entity Configuration. They should not be used in other protocols. The keys an OpenID Provider signs ID tokens with, for example, belong in its `openid_provider` metadata.

The signer takes the keys as a [FederationEntityKeys](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/FederationEntityKeys.java), which gives the keys to publish, the historical keys and signing. [CredentialFederationEntityKeys](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/CredentialFederationEntityKeys.java) implements it with a [PkiCredentialCollection](https://docs.swedenconnect.se/credentials-support/#pki-credential-collection) from [credentials-support](https://docs.swedenconnect.se/credentials-support/):

```java
final PkiCredentialCollection credentials = new PkiCredentialCollection(List.of(current, next, previous));
final FederationEntityKeys keys = new CredentialFederationEntityKeys(credentials);
```

The lifecycle of each key comes from the [credential metadata](https://docs.swedenconnect.se/credentials-support/#credential-metadata) `active-from`, `active-to` and `revoked-at`:

- The published keys are the credentials that are active or not yet active, so that a new key is published before it is used.
- The statements are signed with the active credential that has the latest `active-from`.
- The historical keys are the credentials that are no longer active. Their `exp` is the time the key stopped being valid for signing, which is the earliest of `expires-at` and `active-to`, or `revoked-at` if neither is set.

Only credentials for signing are used, that is, those whose `usage` is `signing` or not set. The collection evaluates the lifecycle with its own clock, which should be the same as the clock given to the builders.

An entity that publishes its Entity Configuration with an [EntityConfigurationProvider](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationProvider.java) gets the key rollover done for it, see [Publishing the Entity Configuration](publishing-entity-configuration.html).

A retired key does not have to be kept as a credential with its private key. It can be given as a public JWK with a `kid` and an `exp`, and is then included in the historical keys:

```java
final FederationEntityKeys keys = new CredentialFederationEntityKeys(credentials)
    .withRetiredKeys(List.of(retiredJwk))
    .withAllowedAlgorithms(List.of(JWSAlgorithm.ES256, JWSAlgorithm.RS256));
```

<a name="builders-and-the-signer"></a>
## 2. Builders and the Signer

The builders in the package [se.swedenconnect.oidf.base.builder](https://github.com/swedenconnect/openid-federation-base/tree/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/builder) build the claims set of a statement, and never sign. `build()` gives the claims set, and fails with an `IllegalStateException` if a required claim is missing or the settings do not fit together.

[FederationStatementSigner](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FederationStatementSigner.java) signs the claims sets of all statement types with an entity's Federation Entity Keys. It sets the `typ` header of each type, and gives the statement as the same type that parsing gives, for example [EntityConfigurationJwt](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/model/EntityConfigurationJwt.java).

```java
final FederationStatementSigner signer = new FederationStatementSigner(keys);
final EntityConfigurationJwt configuration = signer.sign(builder.build());
```

A statement is valid for 7 days unless another lifetime is set with `lifetime`, and the issue time comes from the clock of the [ClockSettings](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/ClockSettings.java) given with `clockSettings`.

<a name="entity-configurations"></a>
## 3. Entity Configurations

One builder, [EntityConfigurationBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/builder/EntityConfigurationBuilder.java), builds the Entity Configuration of an entity in any role. The Javadoc of each method tells which roles the claim is for, for example "Trust Anchor only" for `trustMarkIssuers` and `trustMarkOwner`.

```java
final EntityConfigurationClaimsSet claimsSet = new EntityConfigurationBuilder(entityId)
    .jwks(keys.getJwkSet())
    .authorityHints(List.of(intermediate))
    .metadata(EntityType.OPENID_RELYING_PARTY, rpMetadata.buildMap())
    .metadata(EntityType.FEDERATION_ENTITY, federationEntityMetadata.buildMap())
    .trustMark(trustMark)
    .build();
```

The `jwks` claim is required, and is normally the published keys of the [FederationEntityKeys](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/FederationEntityKeys.java) that sign. The builder checks only what holds for every Entity Configuration. It allows `trust_anchor_hints` only together with `authority_hints`, no additional claim with the name of a defined claim, and no `registration_policy`. That a leaf entity or an Intermediate Entity has `authority_hints` is up to the application. One Entity Configuration can hold metadata for several Entity Types, for example an OpenID Provider and an OAuth Authorization Server under one entity identifier.

<a name="templates"></a>
### 3.1. Templates

An [EntityConfigurationTemplate](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationTemplate.java) holds everything in an Entity Configuration that the application decides. That is the entity identifier, `authority_hints`, `trust_anchor_hints`, the metadata, `trust_mark_issuers`, `trust_mark_owners` and additional claims. It does not hold `iat`, `exp`, `jwks` and `trust_marks`, which change each time the Entity Configuration is signed. A template is immutable, and makes the same checks as the builder when it is created.

```java
final EntityConfigurationTemplate template = new EntityConfigurationTemplate(entityId, List.of(intermediate), null,
    Map.of(EntityType.OPENID_RELYING_PARTY, rpMetadata.buildMap()), null, null, null, null);

final EntityConfigurationClaimsSet claimsSet = new EntityConfigurationBuilder(template)
    .jwks(keys.getJwkSet())
    .build();
```

A template is what an [EntityConfigurationProvider](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationProvider.java) signs from, see [Publishing the Entity Configuration](publishing-entity-configuration.html).

<a name="trust-marks-from-their-issuers"></a>
### 3.2. Trust Marks from Their Issuers

An entity normally gets its trust marks from the trust mark endpoint of each issuer. [TrustMarkFetcher](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/TrustMarkFetcher.java) fetches a trust mark through a [FederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/FederationClient.java), so the client's caching applies, and checks it before it is returned:

```java
final TrustMarkFetcher fetcher = new TrustMarkFetcher(client, clockSettings);

builder.trustMark(fetcher.fetch(issuer, trustMarkType, entityId));
```

The trust mark must have the requested issuer, subject and trust mark type, a valid signature with the keys in the issuer's Entity Configuration, and valid time claims. The issuer is not validated through a trust chain, and a delegation in the trust mark is not checked, since that needs the Trust Anchor. The entities that read the trust mark make those checks. The issuer must always be given.

Each fetch fails on its own with a [FederationFetchException](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FederationFetchException.java) or a [FederationValidationException](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FederationValidationException.java), so the application decides whether an Entity Configuration is built without a trust mark that could not be obtained, or not at all. An [EntityConfigurationProvider](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationProvider.java) fetches and renews the trust marks itself.

<a name="additional-claims"></a>
### 3.3. Additional Claims

A claim that the specification does not define for the statement is added with `claim(name, value)`. If the recipient must understand it, use `criticalClaim(name, value)` instead, and the claim is listed in `crit`. The builder writes `crit` itself, and leaves it out when no claim is critical. Claims that the specification defines are set with the named methods, and `claim` rejects them.

`crit`, `authority_hints`, `trust_anchor_hints` and `metadata_policy_crit` are never written as empty arrays.

<a name="subordinate-statements"></a>
## 4. Subordinate Statements

[SubordinateStatementBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/builder/SubordinateStatementBuilder.java) is used by a Trust Anchor or Intermediate Entity for a statement about an Immediate Subordinate. It is signed with the issuer's keys, and its `jwks` claim is the subordinate's keys:

```java
final SubordinateStatementJwt statement = new FederationStatementSigner(issuerKeys).sign(
    new SubordinateStatementBuilder(issuer, subordinate, subordinateJwks)
        .metadataPolicy(EntityType.OPENID_RELYING_PARTY, policy)
        .constraints(new TrustChainConstraints(1, null, null, null))
        .build());
```

`metadata_policy_crit` may only list operators that are not among the standard operators of the specification.

For a subordinate that does not publish its own Entity Configuration, `ecLocation` sets the `ec_location` claim of [OpenID Federation Entity Configuration Hosting 1.0](https://www.oidc.se/specifications/openid-federation-hosting-1_0.html). It takes either an `https` URL where the Entity Configuration is published, or the Entity Configuration itself, which is then written as a data URL. The claim is never listed in `crit`.

`registrationPolicy` sets the `registration_policy` claim of [OpenID Federation Registration Policy 1.0](https://www.oidc.se/specifications/openid-federation-registration-policy-1_0.html), which holds the URIs of the registration policies that the issuer applied when it registered the subordinate. Pass `true` as the second argument to list the claim in `crit`, so that a recipient that does not understand it rejects the statement. The claim must not be included in an Entity Configuration, and [EntityConfigurationBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/builder/EntityConfigurationBuilder.java) rejects it.

<a name="trust-marks"></a>
## 5. Trust Marks

[TrustMarkBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/builder/TrustMarkBuilder.java) builds a trust mark, which is signed with the issuer's keys. A trust mark has no default lifetime, so choose `lifetime`, `expirationTime` or `noExpiration`, or `build()` fails. A trust mark without an expiration time is valid until its status says otherwise.

```java
final TrustMarkJwt trustMark = new FederationStatementSigner(issuerKeys).sign(
    new TrustMarkBuilder(issuer, subject, trustMarkType)
        .lifetime(Duration.ofDays(365))
        .ref(URI.create("https://tmi.example.com/about"))
        .delegation(delegation)
        .build());
```

An issuer that is not the owner of the trust mark type adds the owner's delegation. The builder checks that the delegation is issued to the issuer for the same trust mark type, and that the trust mark is not valid longer than the delegation.

<a name="signed-jwk-sets"></a>
## 6. Signed JWK Sets

[SignedJwksBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/builder/SignedJwksBuilder.java) builds the signed JWK Set that an entity publishes at the `signed_jwks_uri` of an Entity Type (OpenID Federation 1.0, [Section 5.2.1](https://openid.net/specs/openid-federation-1_0.html#section-5.2.1)), which is signed with the entity's Federation Entity Keys. Both `iss` and `sub` are the entity. The keys of the Entity Type are given as a `JWKSet`, or as credentials that are made public JWKs without the certificate chain. The set has no `exp` unless `lifetime` or `expirationTime` is chosen.

```java
final SignedJwksJwt signedJwks = new FederationStatementSigner(keys).sign(
    new SignedJwksBuilder(entityId, List.of(signingCredential), null)
        .lifetime(Duration.ofDays(1))
        .build());
```

Serve `signedJwks.serialize()` with the content type `application/jwk-set+jwt`. When the set has both signing and encryption keys, every key must have `use`, or `build()` fails.

<a name="metadata"></a>
## 7. Metadata

Entity Configurations and Subordinate Statements carry metadata for each Entity Type of the subject (OpenID Federation 1.0, [Section 5](https://openid.net/specs/openid-federation-1_0.html#section-5)). The `nimbus-oidf-addons` module has a builder for each of the Entity Types `openid_relying_party`, `openid_provider` and `federation_entity`, in the package [se.swedenconnect.oidf.base.nimbus.metadata](https://github.com/swedenconnect/openid-federation-base/tree/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/metadata).

| Builder | Entity Type | Builds |
| :--- | :--- | :--- |
| [RelyingPartyMetadataBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/metadata/RelyingPartyMetadataBuilder.java) | `openid_relying_party` | Nimbus `OIDCClientMetadata` |
| [OpenIdProviderMetadataBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/metadata/OpenIdProviderMetadataBuilder.java) | `openid_provider` | Nimbus `OIDCProviderMetadata` |
| [FederationEntityMetadataBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/metadata/FederationEntityMetadataBuilder.java) | `federation_entity` | [FederationEntityMetadata](https://github.com/swedenconnect/openid-federation-base/blob/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/metadata/FederationEntityMetadata.java) |

Each builder has methods for the parameters used in a federation, including the parameters that all Entity Types share, such as `organization_name`, `display_name`, `logo_uri` and `jwks`, and the OIDC Sweden parameters `organization_identifier` and the discovery parameters of the OpenID Provider. Any other parameter is set with `parameter(name, value)`.

Human-readable parameters can be given for a language, which gives a parameter name such as `display_name#sv`:

```java
final Map<String, Object> metadata = new RelyingPartyMetadataBuilder()
    .clientName("Example service")
    .clientName("Exempeltjänst", "sv")
    .redirectUris(List.of(URI.create("https://rp.example.com/callback")))
    .tokenEndpointAuthMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
    .jwks(jwkSet)
    .buildMap();
```

`buildMap()` checks the metadata and gives it as JSON, for use in a statement. It fails with an `IllegalStateException` if the Nimbus SDK finds a required parameter missing or a value invalid, but the map holds exactly the parameters that were assigned. The statement builders take metadata as maps because the Nimbus metadata classes cannot tell an assigned value from a default. `OIDCProviderMetadata` writes `request_uri_parameter_supported` even when it was never set, and several classes leave out boolean parameters that were set to `false`.

`toMap()` gives the same map without any checks, for partial metadata such as the metadata that a superior adds in a Subordinate Statement. `build()` gives the Nimbus metadata object, with the same checks as `buildMap()`. For an OpenID Provider, the SDK requires `subject_types_supported` and one of `jwks`, `jwks_uri` and `signed_jwks_uri`.

The [FederationEntityMetadata](https://github.com/swedenconnect/openid-federation-base/blob/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/metadata/FederationEntityMetadata.java) class of the Nimbus SDK follows an earlier draft of the specification. It lacks several endpoints and informational parameters, and drops parameters it does not know. [FederationEntityMetadata](https://github.com/swedenconnect/openid-federation-base/blob/main/nimbus-oidf-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/metadata/FederationEntityMetadata.java) extends it with the parameters of the final specification and keeps other parameters as custom parameters.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
