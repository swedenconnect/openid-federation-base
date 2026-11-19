![Logo](docs/images/sweden-connect.png)


# Sweden Connect OpenID Federation Base

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg) ![Maven Central](https://img.shields.io/maven-central/v/se.swedenconnect.oidf.base/openid-federation-base-parent.svg)

This repository comprises of Java libraries for applications that take part in an [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html), mainly Relying Parties and OpenID Providers.

The libraries fetch and cache federation data, build and validate trust chains, resolve entities, either locally or through a remote resolver, and build signed statements such as Entity Configurations, Subordinate Statements and trust marks.

-----

## About

The repository comprises of the following modules:

- [nimbus-addons](nimbus-addons) - Extensions to the Nimbus OAuth 2.0 SDK: metadata policy operators and metadata builders.

- [oidf-core](oidf-core) - Statement types, the federation client, caching, statement builders and trust mark checks.

- [oidf-trust](oidf-trust) - Building and validating trust chains, applying metadata policy, collecting trust marks and resolving entities locally.

- [oidf-resolver-client](oidf-resolver-client) - A client for a remote resolver, with local resolution as fallback.

- [oidf-spring](oidf-spring) - Spring support: a federation client on Spring's `RestClient`, and cache stores on Spring's cache support and on Spring Data Redis.

## Documentation

See [https://docs.swedenconnect.se/openid-federation-base](https://docs.swedenconnect.se/openid-federation-base/) for documentation.

Also, see the [Release Notes](https://docs.swedenconnect.se/openid-federation-base/release-notes.html).

For maintainers, [Releasing](internal/release.md) describes how a release is made and published.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
