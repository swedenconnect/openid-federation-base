![Logo](images/sweden-connect.png)

# Error Codes

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**Error Codes**](#error-codes)

2. [**The Codes of oidf-core**](#the-codes-of-oidf-core)

3. [**The Codes of oidf-trust**](#the-codes-of-oidf-trust)

<a name="error-codes"></a>
## 1. Error Codes

Every exception of the libraries, that is every [FederationException](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FederationException.java), has an error code that tells what kind of error it is, with `getErrorCode()`. The message says what went wrong in the case at hand, while the code is the same for all errors of a kind, so that an application can act on it, count it or write it to an audit log. The events that report a failure have the error code too, and the audit events give it as `error.code`, see [Events and Audit Logging](events.html).

A code has the form `error.oidf.<code>`, for example `error.oidf.invalid-signature`. The codes are string constants in [ErrorCodes](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/ErrorCodes.java) and [TrustErrorCodes](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-trust/src/main/java/se/swedenconnect/oidf/base/trust/TrustErrorCodes.java). `ErrorCodes.of(exception)` gives the code of any exception, and `error.oidf.general` for an exception that is not one of the libraries'.

An exception that wraps another one has the code of the cause, when the cause has one. For example, a peer that could not be resolved because no trust chain was found has the code `error.oidf.no-trust-chain`, and the message tells which peer.

<a name="the-codes-of-oidf-core"></a>
## 2. The Codes of oidf-core

| Code | Error |
| :--- | :--- |
| `error.oidf.general` | An error without a code of its own, for example an unexpected exception. |
| `error.oidf.invalid-entity-identifier` | An entity identifier that does not follow OpenID Federation 1.0, [Section 1.2](https://openid.net/specs/openid-federation-1_0.html#section-1.2). |
| `error.oidf.invalid-json` | Data that is not a JSON object or array, or an element of the wrong type. |
| `error.oidf.invalid-jwt` | Not a signed JWT, the wrong `typ`, a missing `kid` or invalid claims. |
| `error.oidf.invalid-signature` | No key with the `kid`, a key that cannot verify the signature, or an invalid signature. |
| `error.oidf.invalid-time` | A statement that is issued in the future, or has expired. |
| `error.oidf.invalid-jwks` | Not a JWK Set, a JWK Set with a private key, no keys published, or keys without `use`. |
| `error.oidf.invalid-trust-mark` | A trust mark with the wrong issuer, subject or type, or a broken delegation. |
| `error.oidf.signing-failed` | A statement of the entity's own could not be signed. |
| `error.oidf.fetch-http-status` | A fetch got an HTTP status that is not a success. |
| `error.oidf.fetch-timeout` | A fetch timed out. |
| `error.oidf.fetch-connection-error` | A fetch could not connect, or the connection failed. |
| `error.oidf.fetch-invalid-response` | A fetch got a response that could not be used. |
| `error.oidf.fetch-no-endpoint` | The entity publishes no usable endpoint for a fetch. |
| `error.oidf.fetch-authentication-required` | The endpoint requires client authentication that cannot be given. |

The codes of the fetch errors are those of the types of [FetchError](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/FetchError.java), see [Fetching Federation Data](fetching-federation-data.html).

<a name="the-codes-of-oidf-trust"></a>
## 3. The Codes of oidf-trust

| Code | Error |
| :--- | :--- |
| `error.oidf.no-trust-chain` | No valid trust chain was found, for an entity, a trust mark issuer or a federation resolver. |
| `error.oidf.request-limit-reached` | A trust chain build used up its requests before a chain was found. |
| `error.oidf.invalid-trust-chain` | A trust chain failed validation, for example a constraint or a Trust Anchor that is not trusted. |
| `error.oidf.metadata-resolution-failed` | Metadata policies could not be combined or applied, or removed all metadata. |
| `error.oidf.trust-mark-issuer-not-trusted` | A trust mark was rejected, since its issuer has no valid trust chain. |
| `error.oidf.trust-mark-issuer-not-accepted` | A trust mark was rejected, since its issuer is not accepted for the trust mark type. |
| `error.oidf.trust-mark-status-unavailable` | A trust mark was rejected, since its status could not be obtained. |
| `error.oidf.trust-mark-not-active` | A trust mark was rejected, since its status is not active. |
| `error.oidf.unknown-resolver-key` | A resolve response is signed with a key that the federation resolver is not known to have. |
| `error.oidf.invalid-resolve-response` | A resolve response with the wrong issuer or subject, or a `trust_chain` that is not valid. |

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
