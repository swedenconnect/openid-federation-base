![Logo](images/sweden-connect.png)

# Building Statements

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Federation Entity Keys

Every statement an entity issues is signed with its Federation Entity Keys (OpenID Federation 1.0, [Section 3.1.1](https://openid.net/specs/openid-federation-1_0.html#section-3.1.1)). These are the keys in the `jwks` claim of its Entity Configuration. They should not be used in other protocols: the keys an OpenID Provider signs ID tokens with, for example, belong in its `openid_provider` metadata.

The builders take the keys as a [FederationEntityKeys](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/FederationEntityKeys.java), which gives the keys to publish, the historical keys and signing. `CredentialFederationEntityKeys` implements it with a `PkiCredentialCollection` from [credentials-support](https://github.com/swedenconnect/credentials-support):

```java
PkiCredentialCollection credentials = new PkiCredentialCollection(List.of(current, next, previous));
FederationEntityKeys keys = new CredentialFederationEntityKeys(credentials);
```

The lifecycle of each key comes from the credential metadata `active-from`, `active-to` and `revoked-at`:

- The published keys are the credentials that are active or not yet active, so that a new key is published before it is used.
- The statements are signed with the active credential that has the latest `active-from`.
- The historical keys are the credentials that are no longer active. Their `exp` is the time the key stopped being valid for signing: the earliest of `expires-at` and `active-to`, or `revoked-at` if neither is set.

Only credentials for signing are used, that is, those whose `usage` is `signing` or not set. The collection evaluates the lifecycle with its own clock, which should be the same as the clock given to the builders.

A retired key does not have to be kept as a credential with its private key. It can be given as a public JWK with a `kid` and an `exp`, and is then included in the historical keys:

```java
FederationEntityKeys keys = new CredentialFederationEntityKeys(credentials)
    .withRetiredKeys(List.of(retiredJwk))
    .withAllowedAlgorithms(List.of(JWSAlgorithm.ES256, JWSAlgorithm.RS256));
```

## Entity Configurations

There is one builder for each role of an entity, in the package [se.swedenconnect.oidf.base.builder](https://github.com/swedenconnect/openid-federation-base/tree/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/builder):

| Builder | Role | Rules |
|---|---|---|
| `LeafEntityConfigurationBuilder` | Leaf entity, for example an RP or OP | `authority_hints` is required |
| `IntermediateEntityConfigurationBuilder` | Intermediate Entity | `authority_hints` is required |
| `TrustAnchorEntityConfigurationBuilder` | Trust Anchor | Adds `trust_mark_issuers` and `trust_mark_owners`. `trust_anchor_hints` only together with `authority_hints` |

```java
EntityConfigurationJwt configuration = new LeafEntityConfigurationBuilder(entityId, keys)
    .authorityHints(List.of(intermediate))
    .metadata(EntityType.OPENID_RELYING_PARTY, rpMetadata.buildMap())
    .metadata(EntityType.FEDERATION_ENTITY, federationEntityMetadata.buildMap())
    .trustMark(trustMark)
    .build();
```

The `jwks` claim is the published keys of the `FederationEntityKeys`. A statement is valid for 7 days unless another lifetime is set with `lifetime`, and the issue time comes from the clock of the `ClockSettings` given with `clockSettings`. `build()` gives the statement as the same type that parsing gives, and fails with an `IllegalStateException` if a required claim is missing.

### Trust Marks from Their Issuers

An entity normally gets its trust marks from the trust mark endpoint of each issuer. [TrustMarkFetcher](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/TrustMarkFetcher.java) fetches a trust mark through a `FederationClient`, so the client's caching applies, and checks it before it is returned:

```java
TrustMarkFetcher fetcher = new TrustMarkFetcher(client, clockSettings);

builder.trustMark(fetcher.fetch(issuer, trustMarkType, entityId));
```

The trust mark must have the requested issuer, subject and trust mark type, a valid signature with the keys in the issuer's Entity Configuration, and valid time claims. The issuer is not validated through a trust chain, and a delegation in the trust mark is not checked, since that needs the Trust Anchor. The entities that read the trust mark make those checks. The issuer must always be given.

Each fetch fails on its own with a `FederationFetchException` or a `FederationValidationException`, so the application decides whether an Entity Configuration is built without a trust mark that could not be obtained, or not at all.

### Claims of Your Own

A claim that the specification does not define for the statement is added with `claim(name, value)`. If the recipient must understand it, use `criticalClaim(name, value)` instead, and the claim is listed in `crit`. The builder writes `crit` itself, and leaves it out when no claim is critical. Claims that the specification defines are set with the named methods, and `claim` rejects them.

`crit`, `authority_hints`, `trust_anchor_hints` and `metadata_policy_crit` are never written as empty arrays.

## Subordinate Statements

`SubordinateStatementBuilder` is used by a Trust Anchor or Intermediate Entity for a statement about an Immediate Subordinate. It is signed with the issuer's keys, and its `jwks` claim is the subordinate's keys:

```java
SubordinateStatementJwt statement = new SubordinateStatementBuilder(issuer, subordinate, subordinateJwks, keys)
    .metadataPolicy(EntityType.OPENID_RELYING_PARTY, policy)
    .constraints(new TrustChainConstraints(1, null, null, null))
    .build();
```

`metadata_policy_crit` may only list operators that are not among the standard operators of the specification.

For a subordinate that does not publish its own Entity Configuration, `ecLocation` sets the `ec_location` claim of [OpenID Federation Entity Configuration Hosting 1.0](https://www.oidc.se/specifications/openid-federation-hosting-1_0.html). It takes either an `https` URL where the Entity Configuration is published, or the Entity Configuration itself, which is then written as a data URL. The claim is never listed in `crit`.

`registrationPolicy` sets the `registration_policy` claim of [OpenID Federation Registration Policy 1.0](https://www.oidc.se/specifications/openid-federation-registration-policy-1_0.html): the URIs of the registration policies that the issuer applied when it registered the subordinate. Pass `true` as the second argument to list the claim in `crit`, so that a recipient that does not understand it rejects the statement. The claim must not be included in an Entity Configuration, and the Entity Configuration builders reject it.

## Trust Marks

`TrustMarkBuilder` builds a trust mark signed with the issuer's keys. A trust mark has no default lifetime: choose `lifetime`, `expirationTime` or `noExpiration`, otherwise `build()` fails. A trust mark without an expiration time is valid until its status says otherwise.

```java
TrustMarkJwt trustMark = new TrustMarkBuilder(issuer, subject, trustMarkType, keys)
    .lifetime(Duration.ofDays(365))
    .ref(URI.create("https://tmi.example.com/about"))
    .delegation(delegation)
    .build();
```

An issuer that is not the owner of the trust mark type adds the owner's delegation. The builder checks that the delegation is issued to the issuer for the same trust mark type, and that the trust mark is not valid longer than the delegation.

## Signed JWK Sets

`SignedJwksBuilder` builds the signed JWK Set that an entity publishes at the `signed_jwks_uri` of an Entity Type (OpenID Federation 1.0, Section 5.2.1), signed with the entity's Federation Entity Keys. Both `iss` and `sub` are the entity. The keys of the Entity Type are given as a `JWKSet`, or as credentials that are made public JWKs without the certificate chain. The set has no `exp` unless `lifetime` or `expirationTime` is chosen.

```java
SignedJwksJwt signedJwks = new SignedJwksBuilder(entityId, List.of(signingCredential), null, keys)
    .lifetime(Duration.ofDays(1))
    .build();
```

Serve `signedJwks.serialize()` with the content type `application/jwk-set+jwt`. When the set has both signing and encryption keys, every key must have `use`; `build()` fails otherwise.

## Metadata

Entity Configurations and Subordinate Statements carry metadata for each Entity Type of the subject (OpenID Federation 1.0, [Section 5](https://openid.net/specs/openid-federation-1_0.html#section-5)). The `nimbus-addons` module has a builder for each of the Entity Types `openid_relying_party`, `openid_provider` and `federation_entity`, in the package [se.swedenconnect.oidf.base.nimbus.metadata](https://github.com/swedenconnect/openid-federation-base/tree/main/nimbus-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/metadata).

| Builder | Entity Type | Builds |
|---|---|---|
| `RelyingPartyMetadataBuilder` | `openid_relying_party` | Nimbus `OIDCClientMetadata` |
| `OpenIdProviderMetadataBuilder` | `openid_provider` | Nimbus `OIDCProviderMetadata` |
| `FederationEntityMetadataBuilder` | `federation_entity` | `FederationEntityMetadata` |

Each builder has methods for the parameters used in a federation, including the parameters that all Entity Types share, such as `organization_name`, `display_name`, `logo_uri` and `jwks`, and the OIDC Sweden parameters `organization_identifier` and the discovery parameters of the OpenID Provider. Any other parameter is set with `parameter(name, value)`.

Human-readable parameters can be given for a language, which gives a parameter name such as `display_name#sv`:

```java
Map<String, Object> metadata = new RelyingPartyMetadataBuilder()
    .clientName("Example service")
    .clientName("Exempeltjänst", "sv")
    .redirectUris(List.of(URI.create("https://rp.example.com/callback")))
    .tokenEndpointAuthMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
    .jwks(jwkSet)
    .buildMap();
```

`buildMap()` checks the metadata and gives it as JSON, for use in a statement. It fails with an `IllegalStateException` if the Nimbus SDK finds a required parameter missing or a value invalid, but the map holds exactly the parameters that were assigned. The statement builders take metadata as maps because the Nimbus metadata classes cannot tell an assigned value from a default. `OIDCProviderMetadata` writes `request_uri_parameter_supported` even when it was never set, and several classes leave out boolean parameters that were set to `false`.

`toMap()` gives the same map without any checks, for partial metadata such as the metadata that a superior adds in a Subordinate Statement. `build()` gives the Nimbus metadata object, with the same checks as `buildMap()`. For an OpenID Provider, the SDK requires `subject_types_supported` and one of `jwks`, `jwks_uri` and `signed_jwks_uri`.

The `FederationEntityMetadata` class of the Nimbus SDK follows an earlier draft of the specification. It lacks several endpoints and informational parameters, and drops parameters it does not know. `FederationEntityMetadata` extends it with the parameters of the final specification and keeps other parameters as custom parameters.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
