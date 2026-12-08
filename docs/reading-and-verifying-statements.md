![Logo](images/sweden-connect.png)

# Reading and Verifying Statements

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**Statement Types**](#statement-types)

    1.1. [Why not the Nimbus classes](#why-not-the-nimbus-classes)

2. [**Parsing**](#parsing)

3. [**Verifying**](#verifying)

    3.1. [Clock and Clock Skew](#clock-and-clock-skew)

<a name="statement-types"></a>
## 1. Statement Types

The signed JWTs of OpenID Federation 1.0 are represented by classes in the `oidf-core` package [se.swedenconnect.oidf.base.model](https://github.com/swedenconnect/openid-federation-base/tree/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/model):

| Class | JWT | `typ` |
|---|---|---|
| `EntityConfigurationJwt` | Entity Configuration | `entity-statement+jwt` |
| `SubordinateStatementJwt` | Subordinate Statement | `entity-statement+jwt` |
| `TrustMarkJwt` | Trust Mark | `trust-mark+jwt` |
| `TrustMarkDelegationJwt` | Trust Mark delegation | `trust-mark-delegation+jwt` |
| `TrustMarkStatusResponseJwt` | Trust Mark Status Response | `trust-mark-status-response+jwt` |
| `ResolveResponseJwt` | Resolve response | `resolve-response+jwt` |
| `HistoricalKeysJwt` | Historical keys response | `jwk-set+jwt` |
| `SignedJwksJwt` | Signed JWK Set at a `signed_jwks_uri` | `jwk-set+jwt` |

`EntityConfigurationJwt` and `SubordinateStatementJwt` share the abstract base class `EntityStatementJwt`. A `HistoricalKeysJwt` holds the Federation Entity Keys that an entity no longer uses, as a Nimbus `JWKSet`; each key gives its expiration time and any revocation, with its time and reason, through the Nimbus `JWK`. Each class gives the issuer, the subject and the time claims directly, and the Nimbus `SignedJWT` with `getSignedJWT()`. All claims are available through `getClaimsSet()`, which gives a copy of the claims set, so that changes to it do not affect the statement. The claims set is from the `nimbus-addons` package [se.swedenconnect.oidf.base.nimbus.federation](https://github.com/swedenconnect/openid-federation-base/tree/main/nimbus-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/federation), with typed getters for the claims of OpenID Federation 1.0.

<a name="why-not-the-nimbus-classes"></a>
### 1.1. Why not the Nimbus classes

The Nimbus SDK has classes for these JWTs, but they follow an earlier draft of the specification. They use claim names that have since been changed, such as `trust_marks_issuers`, `policy_language_crit` and `id` (now `trust_mark_issuers`, `metadata_policy_crit` and `trust_mark_type`), and they lack claims such as `trust_anchor_hints`, `trust_mark_owners` and `delegation`. The trust mark status response is a signed JWT in the final specification, but a JSON object in the Nimbus SDK.

The claims sets of `nimbus-addons` therefore extend the Nimbus claims sets where possible. The methods of the Nimbus classes for renamed claims are deprecated and read and write the claims of the final specification. Where a Nimbus class is final, such as `TrustMarkEntry` and `TrustChainConstraints`, `nimbus-addons` has its own class with the same name.

<a name="parsing"></a>
## 2. Parsing

```java
EntityConfigurationJwt configuration = EntityConfigurationJwt.parse(jwt);
List<EntityID> superiors = configuration.getClaimsSet().getAuthorityHints();

// When the kind is not known, EntityStatementJwt.parse gives the right class
if (EntityStatementJwt.parse(jwt) instanceof SubordinateStatementJwt statement) {
  TrustChainConstraints constraints = statement.getClaimsSet().getTrustChainConstraints();
}
```

Parsing fails with a `FederationValidationException` if the JWT has the wrong `typ` or no `kid`, lacks a required claim, has a claim of the wrong JSON type, holds an entity identifier that does not follow Section 1.2 of the specification, or holds a claim that only the other kind of Entity Statement may have. Entity identifiers must use the `https` scheme, have a host, and have no query, fragment or user information.

JWTs inside a JWT are parsed at the same time: the trust marks of an Entity Configuration, the delegation of a trust mark, and the trust chain of a resolve response. Parsing does not check signatures or time.

<a name="verifying"></a>
## 3. Verifying

Signatures and time claims are checked by a `FederationJwtVerifier`:

```java
FederationJwtVerifier verifier = new FederationJwtVerifier(ClockSettings.defaults());

verifier.verifyEntityConfiguration(entityConfiguration);   // with its own jwks
verifier.verify(subordinateStatement, superiorConfiguration.getJwks());
verifier.verifyTrustMark(trustMark, subject, issuer, issuerKeys, owner);
verifier.verifySignedJwks(signedJwks, entityId, entityConfiguration.getJwks());
```

The signature is verified with the key that the `kid` header names. RSA and EC keys are supported. The JWT must not be issued in the future (`iat`) and must not have expired (`exp`, when present).

`verifySignedJwks` verifies a signed JWK Set with the Federation Entity Keys of the entity that owns the keys, taken from its validated Entity Configuration. The `sub` must be that entity, and the keys must follow the `use` rule of OpenID Federation 1.0, Section 5.2.1. A signed JWK Set may lack `iat` and `exp`. An `iss` other than the entity is accepted, since the set is signed with the entity's own keys, and is logged at INFO.

`verifyTrustMark` also checks the `iss` and `sub` of the trust mark. If the Trust Anchor lists an owner of the trust mark type in its `trust_mark_owners` claim, the owner is given as the last argument, and the trust mark must then have a valid delegation from that owner.

<a name="clock-and-clock-skew"></a>
### 3.1. Clock and Clock Skew

All time checks use the clock and the clock skew of a `ClockSettings`. `ClockSettings.defaults()` gives the system clock in UTC and a clock skew of 15 seconds. Use `withClockSkew` to allow another clock skew, and `withClock` to set the time, for example in tests:

```java
ClockSettings settings = ClockSettings.defaults().withClockSkew(Duration.ofSeconds(30));
```

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
