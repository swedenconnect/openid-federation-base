![Logo](images/sweden-connect.png)

# OpenID Federation Base

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

The [openid-federation-base](https://github.com/swedenconnect/openid-federation-base) repository comprises Java libraries for applications that take part in an [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html), mainly Relying Parties and OpenID Providers.

The libraries fetch and cache federation data, build and validate trust chains, resolve entities, either locally or through a federation resolver, and build signed statements such as Entity Configurations, Subordinate Statements and trust marks.

## Modules

- `nimbus-addons` - Extensions to the Nimbus OAuth 2.0 SDK: metadata policy operators and metadata builders.

- `oidf-core` - Statement types, the federation client, caching, statement builders, trust mark checks and publishing of an entity's own Entity Configuration.

- `oidf-trust` - Building and validating trust chains, applying metadata policy, collecting trust marks, resolving entities locally or through a federation resolver, and the peer registry.

- `oidf-spring` - Spring support: a federation client on Spring's `RestClient`, cache stores on Spring's cache support and on Spring Data Redis, a peer store and a federation service state store on Spring Data Redis, the events of the libraries as Spring events, a servlet filter that serves the Entity Configuration, and a scheduler for the background jobs.

- `oidf-spring-boot-autoconfigure` - Spring Boot auto-configuration of the libraries, with settings under `oidf.`, health indicators, an info contributor and actuator endpoints.

- `oidf-spring-boot-starter` - The Spring Boot starter, which brings in the auto-configuration and its dependencies.

## Documentation

- [Fetching Federation Data](fetching-federation-data.html) - The federation client, its endpoints and shortcut methods, errors, Entity Configurations hosted elsewhere and the implementations on `java.net.http` and Apache HttpClient.

- [Caching](caching.html) - Caching of fetched federation data: how the federation client caches, cache modes, expiry and refresh, failed fetches, the cache stores, the in-memory store, how to write your own store, how cached values are read and how failed fetches are recorded.

- [Reading and Verifying Statements](reading-and-verifying-statements.html) - The statement types, parsing, and verifying signatures and time with a clock and clock skew.

- [Trust Chains and Local Resolution](trust-chains-and-resolution.html) - Building and validating trust chains, metadata policy, trust marks and resolving an entity locally.

- [Using a Federation Resolver](federation-resolver.html) - Resolving entities through a federation resolver, and trusting its keys.

- [The Peer Registry](peer-registry.html) - Holding the peers of a Relying Party or an OpenID Provider: sources, filters, the validator and plugins, expiry, background jobs and peer stores.

- [Building Statements](building-statements.html) - Federation Entity Keys and key rollover, the builders and the signer, Entity Configurations and templates, Subordinate Statements, trust marks and the metadata builders.

- [Publishing the Entity Configuration](publishing-entity-configuration.html) - Publishing an entity's own Entity Configuration at `/.well-known/openid-federation`: signing it again before it expires, key rollover, trust marks, the endpoint, and the servlet filter and controller support in Spring.

- [The Spring Boot Starter](spring-boot.html) - Setting up the libraries from configuration in a Spring Boot application: the settings, named items and primary beans, the client and its cache, trust contexts and resolvers, the application's own entity, peer registries and the application's data about a peer, background jobs, and actuator support.

- [Events and Audit Logging](events.html) - Listening to what happens in the federation: the listener interfaces, the events of each area, the federation service monitor and the Spring events, and the audit events of the Spring Boot starter with spring-audit-support.

- [Error Codes](error-codes.html) - The error codes of the exceptions and of the events that report a failure.

- [Release Notes](release-notes.html)

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
