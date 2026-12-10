![Logo](images/sweden-connect.png)

# Publishing the Entity Configuration

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**What Is Published**](#what-is-published)

2. [**The Provider**](#the-provider)

3. [**Key Rollover**](#key-rollover)

4. [**Trust Marks**](#trust-marks)

5. [**The Endpoint**](#the-endpoint)

6. [**Spring**](#spring)

7. [**Events**](#events)

8. [**Not Supported**](#not-supported)

<a name="what-is-published"></a>
## 1. What Is Published

An entity normally publishes its Entity Configuration at its configuration endpoint, which is `/.well-known/openid-federation` under its entity identifier (OpenID Federation 1.0, [Section 9](https://openid.net/specs/openid-federation-1_0.html#section-9)). For `https://example.com/rp` the URL is `https://example.com/rp/.well-known/openid-federation`. Trust Anchors and Intermediate Entities must publish it there, and leaf entities should. An entity that does not publish it there can have it hosted elsewhere, and its superior then gives the location as `ec_location` in its Subordinate Statement about the entity ([OpenID Federation Entity Configuration Hosting 1.0](https://www.oidc.se/specifications/openid-federation-hosting-1_0.html)).

Two classes in the package [se.swedenconnect.oidf.base.publish](https://github.com/swedenconnect/openid-federation-base/tree/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish) do the work:

- [EntityConfigurationProvider](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationProvider.java) keeps the current signed Entity Configuration of one entity. It signs it again before it expires, follows key rollover and fetches the trust marks.
- [EntityConfigurationEndpoint](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationEndpoint.java) answers the requests for one or more entities. It uses no servlet or Spring types, so it works with any HTTP server.

In a Spring application, `oidf-spring` serves the endpoint with a servlet filter or from a controller.

<a name="the-provider"></a>
## 2. The Provider

The provider signs the Entity Configuration from an [EntityConfigurationTemplate](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationTemplate.java) (see [Section 3.1](building-statements.html#templates), [Templates](building-statements.html#templates), of [Building Statements](building-statements.html)), the trust marks it fetches, and the published keys of the [FederationEntityKeys](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/FederationEntityKeys.java), which also sign it.

```java
final EntityConfigurationProvider provider = EntityConfigurationProvider.builder(template, keys)
    .lifetime(Duration.ofDays(7))
    .renewalFactor(0.5)
    .trustMark(new EntityConfigurationTrustMark(issuer, trustMarkType, null, 0.5))
    .federationClient(client)
    .listeners(listeners)
    .build();

final EntityConfigurationJwt configuration = provider.get();
```

A signed Entity Configuration is valid for 7 days by default. It is renewed, that is signed again, after a duration (`renewalInterval`), after a factor of the lifetime (`renewalFactor`), or at the earlier of the two if both are given. With neither, it is renewed after half the lifetime. It is also signed again at once when the template or the keys are replaced, when the published keys or the signing key change, and when a trust mark is added, replaced or left out.

Nothing happens between calls. `get()` does the work that is due and returns the current Entity Configuration, so the requests to the endpoint keep it current. An application that wants the work done regardless of requests calls `refresh()` from a scheduler. Only one thread does the work. While there is a valid Entity Configuration, other callers get it at once and do not wait.

`update(template)` and `update(keys)` replace the template or the keys at runtime, for example after a change of metadata or when a compromised key has been revoked. The change is published at the next `get()` or `refresh()`.

`renew()` fetches the trust marks again and signs the Entity Configuration again before it returns, even if nothing is due. It is meant for an operator who wants a new Entity Configuration at once, for example after a trust mark has been issued again. A trust mark that cannot be fetched is kept while it is valid, as in `refresh()`. `getStatus()` gives the current Entity Configuration, the latest signing failure and the state of each trust mark, for monitoring.

<a name="key-rollover"></a>
## 3. Key Rollover

Planned key rollover follows the credential metadata of the keys (see [Section 1](building-statements.html#federation-entity-keys), [Federation Entity Keys](building-statements.html#federation-entity-keys), of [Building Statements](building-statements.html)). A new key with `active-from` in the future is published in `jwks` at once, and signs from `active-from` (OpenID Federation 1.0, [Section 11.2](https://openid.net/specs/openid-federation-1_0.html#section-11.2)). An old key with `active-to` leaves `jwks` and becomes a historical key. The provider notices both changes at the next call and signs again.

Other entities may have cached the earlier Entity Configuration until its `exp`. Publish a new key at least one Entity Configuration lifetime before its `active-from`, so that every entity knows it before it starts signing. The provider logs at INFO when a new signing key has been published for a shorter time.

A compromised key is given `revoked-at` in its metadata, and the new keys are given to the provider with `update(keys)`.

<a name="trust-marks"></a>
## 4. Trust Marks

Each trust mark is given as an [EntityConfigurationTrustMark](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationTrustMark.java), with the issuer, the trust mark type, and when to fetch it again. The rule is an interval after the fetch, a factor of the trust mark's lifetime (`exp` minus `iat`), or the earlier of the two. With neither, the trust mark is only fetched again when it has expired.

The trust marks are fetched with a [TrustMarkFetcher](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/TrustMarkFetcher.java) through the given [FederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/FederationClient.java), which checks the issuer, subject, type, signature and time claims. They are fetched at the first call, again when the rule says so, and again when they have expired. A new trust mark that differs from the current one makes the provider sign again.

If a fetch fails, or the trust mark fails the checks, the current trust mark is kept while it is valid, and the failure is logged at WARN. If there is no valid trust mark, the Entity Configuration is signed without it. A failed fetch is retried after the retry interval, by default 5 minutes, not at every call. An expired trust mark is never published.

<a name="the-endpoint"></a>
## 5. The Endpoint

The endpoint takes the providers, one per entity. It gets the HTTP method and the full request path, and gives either `null`, when the path is not one of its own, or a response with status, content type, headers and body.

```java
final EntityConfigurationEndpoint endpoint = new EntityConfigurationEndpoint(List.of(rpProvider, opProvider));

final EntityConfigurationResponse response = endpoint.handle(method, path);
```

The path of an entity is the path of its entity identifier, without a trailing `/`, plus `/.well-known/openid-federation`. It is matched against the full request path, including any servlet context path. Behind a reverse proxy that changes the path, the path of each entity can be set in the constructor. The host is not matched, so two entities with the same path are rejected when the endpoint is created.

Only `GET` and `HEAD` are allowed, and other methods give 405 with an `Allow` header. Query parameters are ignored. The response has status 200, the content type `application/entity-statement+jwt` and the signed Entity Configuration. Its `Cache-Control` header is given by the [EntityConfigurationEndpoint.CacheControlConfiguration](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/publish/EntityConfigurationEndpoint.java) passed to the constructor:

- `CacheControlConfiguration.untilExpiration()`, the default, gives a `max-age` that is the time until the earliest `exp` of the Entity Configuration and the trust marks in it.
- `CacheControlConfiguration.maxAge(duration)` gives a fixed `max-age`, but never longer than until the earliest `exp`.
- `CacheControlConfiguration.noStore()` gives `no-store`.

An application with other needs implements the interface itself. One entity can have another cache control than the rest, given per entity identifier in the constructor.

If the Entity Configuration cannot be signed, the last signed one is served while it is valid. Otherwise the response is a `server_error` with status 500 (OpenID Federation 1.0, [Section 8.9](https://openid.net/specs/openid-federation-1_0.html#section-8.9)). The first case is logged at WARN and the second at ERROR, and both are published as events.

<a name="spring"></a>
## 6. Spring

[EntityConfigurationFilter](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/publish/EntityConfigurationFilter.java) serves the endpoint and passes on every other request. The endpoint is public, so register the filter before the Spring Security filter chain:

```java
@Bean
FilterRegistrationBean<EntityConfigurationFilter> entityConfigurationFilter(
    final EntityConfigurationEndpoint endpoint) {
  final FilterRegistrationBean<EntityConfigurationFilter> registration =
      new FilterRegistrationBean<>(new EntityConfigurationFilter(endpoint));
  registration.setOrder(SecurityProperties.DEFAULT_FILTER_ORDER - 1);
  return registration;
}
```

An application that prefers a controller turns the endpoint's response into a `ResponseEntity` with [EntityConfigurationResponseUtils](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/publish/EntityConfigurationResponseUtils.java):

```java
@GetMapping("/.well-known/openid-federation")
ResponseEntity<String> entityConfiguration(final HttpServletRequest request) {
  final EntityConfigurationResponse response = this.endpoint.handle(request.getMethod(), request.getRequestURI());
  return response != null
      ? EntityConfigurationResponseUtils.toResponseEntity(response)
      : ResponseEntity.notFound().build();
}
```

The filter and the controller behave the same, since both use the endpoint.

<a name="events"></a>
## 7. Events

The provider calls the [EntityConfigurationListener](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/event/EntityConfigurationListener.java)s of the holder given with `listeners(...)`. See [Section 8](events.html#entity-configuration-publishing), [Entity Configuration Publishing](events.html#entity-configuration-publishing), of [Events and Audit Logging](events.html). The trust mark fetches also give the federation client's usual call events.

<a name="not-supported"></a>
## 8. Not Supported

Hosting the Entity Configurations of other entities, for which a superior sets `ec_location` in its Subordinate Statements, is not supported. An Intermediate Entity that hosts them is a federation service, and the support belongs there.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
