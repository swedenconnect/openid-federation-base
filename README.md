![Logo](docs/images/sweden-connect.png)


# Sweden Connect OpenID Federation Base

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg) ![Maven Central](https://img.shields.io/maven-central/v/se.swedenconnect.oidf.base/openid-federation-base-parent.svg)

This repository comprises of Java libraries for applications that take part in an [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html), mainly Relying Parties and OpenID Providers.

The libraries fetch and cache federation data, build and validate trust chains, resolve entities, either locally or through a federation resolver, and build signed statements such as Entity Configurations, Subordinate Statements and trust marks.

-----

## About

The repository comprises of the following modules:

- [nimbus-addons](nimbus-addons) - Extensions to the Nimbus OAuth 2.0 SDK: metadata policy operators and metadata builders.

- [oidf-core](oidf-core) - Statement types, the federation client, caching, statement builders, trust mark checks and publishing of an entity's own Entity Configuration.

- [oidf-trust](oidf-trust) - Building and validating trust chains, applying metadata policy, collecting trust marks, resolving entities locally or through a federation resolver, and the peer registry.

- [oidf-spring](oidf-spring) - Spring support: a federation client on Spring's `RestClient`, cache stores on Spring's cache support and on Spring Data Redis, a peer store and a federation service state store on Spring Data Redis, the events of the libraries as Spring events, a servlet filter that serves the Entity Configuration, and a scheduler for the background jobs.

- [oidf-spring-boot-autoconfigure](oidf-spring-boot-autoconfigure) - Spring Boot auto-configuration of the libraries, with settings under `oidf.`, health indicators, an info contributor and actuator endpoints.

- [oidf-spring-boot-starter](oidf-spring-boot-starter) - The Spring Boot starter, which brings in the auto-configuration and its dependencies.

## Documentation

See [https://docs.swedenconnect.se/openid-federation-base](https://docs.swedenconnect.se/openid-federation-base/) for documentation.

Also, see the [Release Notes](https://docs.swedenconnect.se/openid-federation-base/release-notes.html).

For maintainers, [Releasing](internal/release.md) describes how a release is made and published.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
