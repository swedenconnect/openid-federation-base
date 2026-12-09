![Logo](images/sweden-connect.png)

# Fetching Federation Data

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**The Federation Client**](#the-federation-client)

2. [**Shortcut Methods**](#shortcut-methods)

3. [**Entity Configurations Hosted Elsewhere**](#entity-configurations-hosted-elsewhere)

4. [**Keys of an Entity Type**](#keys-of-an-entity-type)

5. [**Metadata Outside the Federation**](#metadata-outside-the-federation)

6. [**Client Authentication**](#client-authentication)

7. [**Caching**](#caching)

8. [**Errors**](#errors)

9. [**Logging the Requests and Responses**](#logging-the-requests-and-responses)

10. [**The java.net.http Implementation**](#the-javanethttp-implementation)

11. [**The Apache HttpClient Implementation**](#the-apache-httpclient-implementation)

12. [**The Spring RestClient Implementation**](#the-spring-restclient-implementation)

13. [**Another HTTP Stack**](#another-http-stack)

<a name="the-federation-client"></a>
## 1. The Federation Client

[FederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/FederationClient.java) has one method for each endpoint of OpenID Federation 1.0: the Entity Configuration, fetch, subordinate listing, trust mark, trust marked entities listing, trust mark status, resolve and historical keys. The responses are parsed into the [statement types](reading-and-verifying-statements.html), and the listings into lists of entity identifiers.

The Entity Configuration is fetched from `/.well-known/openid-federation` under the entity identifier. The other methods take the URL of the endpoint, which is normally read from the federation entity metadata of the entity that publishes it, for example `federation_fetch_endpoint`. An endpoint must use `https`.

```java
FederationClient client = new HttpClientFederationClient();

EntityConfigurationJwt superior = client.entityConfiguration(new EntityID("https://im.example.com"));
Map<String, Object> metadata = superior.getClaimsSet().getMetadata("federation_entity");
URI fetchEndpoint = URI.create((String) metadata.get("federation_fetch_endpoint"));
SubordinateStatementJwt statement = client.fetch(fetchEndpoint, new EntityID("https://rp.example.com"));
```

The shortcut methods below do the lookup of the endpoint for you.

The client checks that a response is what was asked for: that it can be parsed, that a statement has the right `typ`, and that its claims match the request. An Entity Configuration must be issued by and about the requested entity, a Subordinate Statement and a resolve response must be about the requested subject, and a trust mark must have the requested subject and trust mark type. The shortcut methods that are given the Entity Configuration of the superior or the trust mark issuer also check that the statement is issued by that entity. A response that does not match is an invalid response, and is neither cached nor returned.

These checks only compare the claims with the request. The client does not validate the statements: signatures, time claims and trust are checked by the caller, with `FederationJwtVerifier` or when a trust chain is validated, see [Reading and Verifying Statements](reading-and-verifying-statements.html). A caller that validates a statement makes its own checks of the claims too.

<a name="shortcut-methods"></a>
## 2. Shortcut Methods

The shortcut methods find the endpoint themselves. They have the same names as the methods above, but take the entity that publishes the endpoint instead of a URL:

| Shortcut | The endpoint is read from the Entity Configuration of |
|---|---|
| `fetch(superior, subject)` | the superior |
| `subordinateListing(entity)` and `subordinateListing(entity, filter)` | the intermediate or Trust Anchor |
| `trustMark(issuer, trustMarkType, subject)` | the trust mark issuer |
| `trustMarkedListing(issuer, trustMarkType, subject)` | the trust mark issuer |
| `trustMarkStatus(trustMark)` | the issuer of the trust mark, its `iss` |
| `resolve(resolver, subject, trustAnchors, entityTypes)` | the resolver |
| `historicalKeys(entity)` | the entity itself; the response's `iss` must be the entity |

```java
SubordinateStatementJwt statement =
    client.fetch(new EntityID("https://im.example.com"), new EntityID("https://rp.example.com"));
```

Each shortcut comes in two forms:

- With the `EntityID` of the entity, as above. Its Entity Configuration is fetched, and the endpoint is read from it before it has been validated. That is fine for finding an endpoint, since what comes back is a signed statement that must be validated through a trust chain before it is trusted. But it means that the URL that is called comes from data that has not been checked.
- With the `EntityConfigurationJwt` of the entity. The endpoint is read from the statement you give. Use this form when you have validated the Entity Configuration, for example when building a trust chain from a Trust Anchor, so that the endpoint comes from metadata you trust.

```java
EntityConfigurationJwt superior = ...; // validated through its trust chain
SubordinateStatementJwt statement = client.fetch(superior, new EntityID("https://rp.example.com"));
```

When the client has a cache store, the Entity Configuration that a shortcut looks up is taken from the cache, whatever the cache mode of the call; the mode applies to the request to the endpoint. Without a store, it is fetched every time.

If the entity publishes no usable endpoint, that is, the member is missing from its `federation_entity` metadata or is not an `https` URL, the call fails with the error `NO_ENDPOINT`.

<a name="entity-configurations-hosted-elsewhere"></a>
## 3. Entity Configurations Hosted Elsewhere

A superior can put an `ec_location` in its Subordinate Statement about an entity that does not publish its Entity Configuration at `/.well-known/openid-federation` ([OpenID Federation Entity Configuration Hosting 1.0](https://www.oidc.se/specifications/openid-federation-hosting-1_0.html)). Give it to the client, and the Entity Configuration is fetched from that `https` URL, or read from the data URL:

```java
EntityConfigurationJwt ec = client.entityConfiguration(subject, ecLocation);
```

Whether it is fetched from `/.well-known/openid-federation` or from an `ec_location`, the `iss` and `sub` of the Entity Configuration must be the entity identifier that was asked for.

<a name="keys-of-an-entity-type"></a>
## 4. Keys of an Entity Type

An entity publishes the keys of an Entity Type, for example the keys an OpenID Provider signs ID tokens with, in the metadata of that Entity Type: as `jwks`, at a `jwks_uri`, or as a signed JWK Set at a `signed_jwks_uri` (OpenID Federation 1.0, Section 5.2.1). The clients implement [JwksFetcher](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/JwksFetcher.java), which fetches and caches the JWK Sets at the two URLs.

[JwksResolver](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/keys/JwksResolver.java) gets the keys whichever way they are published. Give it the resolved metadata of the Entity Type and the entity's Federation Entity Keys from its validated Entity Configuration:

```java
JwksResolver jwksResolver = new JwksResolver(client, null, null);
EntityJwks keys = jwksResolver.resolve(entityId,
    resolved.getMetadata().getMetadata(EntityType.OPENID_PROVIDER),
    resolved.getTrustChain().getSubjectConfiguration().getJwks());
```

The representations are used in this order:

1. `signed_jwks_uri`, verified with the entity's Federation Entity Keys. If it cannot be fetched or is not valid, `jwks` is used, if the metadata has one.
2. `jwks`, which is protected by the trust chain.
3. `jwks_uri`, which is protected by TLS only, and only used when the metadata has neither of the others.

There is never a fallback from `signed_jwks_uri` to `jwks_uri`. A signed JWK Set protects against someone who can change what is sent over TLS, and such a fallback would let that someone choose the keys.

When a token arrives with a `kid` that is not among the keys, `refresh` gets the keys again from their source, but not sooner than a minimum time, by default 5 minutes, after they were last obtained. Until then, and if the new fetch fails, the current keys are given. This follows key rotation as OpenID Connect Core 1.0, Section 10.1.1, describes it, without letting tokens with made-up key identifiers make the application fetch the keys again and again.

The peer registry uses a `JwksResolver` to put the keys into the metadata of its peers, see [Section 5](peer-registry.html#keys-of-a-peer), [Keys of a Peer](peer-registry.html#keys-of-a-peer), of [The Peer Registry](peer-registry.html).

<a name="metadata-outside-the-federation"></a>
## 5. Metadata Outside the Federation

Some entities publish their metadata as a JSON document outside the federation, for example an OpenID Provider's discovery document at `/.well-known/openid-configuration`. The clients implement [MetadataFetcher](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/MetadataFetcher.java), which fetches and caches such a document. The response must be a JSON object, and nothing else is checked: the caller checks that the metadata belongs to the entity, for example by its `issuer`.

<a name="client-authentication"></a>
## 6. Client Authentication

A federation can allow or require client authentication at its federation endpoints (OpenID Federation 1.0, Section 8.8). An endpoint lists the methods it accepts in its federation entity metadata, for example `federation_fetch_endpoint_auth_methods`; without it, only unauthenticated requests are accepted.

The client asks a [ClientAuthenticationCallback](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/auth/ClientAuthenticationCallback.java), given to the builder with `clientAuthentication(...)`, whenever an endpoint lists methods other than `none`. The callback is told the endpoint, its URL, the entity whose endpoint is called, the methods the endpoint accepts and the signing algorithms the entity lists in `endpoint_auth_signing_alg_values_supported`. It gives the authentication to send, as HTTP headers and parameters for the body, or declines:

- When it gives an authentication, the request is sent as a POST to the endpoint, with the request parameters and the authentication in the body.
- When it declines and the endpoint also accepts `none`, the request is sent without authentication.
- When it declines and the endpoint requires authentication, the call fails at once with the error `AUTHENTICATION_REQUIRED`, and no request is sent.

The default callback never authenticates. The client knows an endpoint's methods only from the Entity Configuration of the entity that publishes it, so authentication is used by the shortcut methods and the methods that take an Entity Configuration. A call made with only the URL of an endpoint is sent without authentication.

[PrivateKeyJwtAuthentication](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/auth/PrivateKeyJwtAuthentication.java) authenticates with `private_key_jwt` to every endpoint that accepts it. The client assertion is signed with our Federation Entity Keys, with a key that supports one of the algorithms the entity lists if there is one, and otherwise as our Entity Configuration is signed. Its audience is the entity whose endpoint is called, and it is made new for each request.

```java
FederationClient client = HttpClientFederationClient.builder()
    .clientAuthentication(new PrivateKeyJwtAuthentication(ourEntityId, ourFederationEntityKeys, null, null))
    .build();
```

A federation that also uses other methods is served by a callback of the application's own, which can use `PrivateKeyJwtAuthentication.create(...)` for `private_key_jwt` and give headers for a method such as `client_secret_basic`. Mutual TLS is set up with the `SSLContext` of the client builder; the callback then only adds `client_id`.

An application that acts as several entities uses one client, and gets a client that authenticates as each entity with `withClientAuthentication(callback)`. That client shares the cache, the listeners and the HTTP client of the first one. Responses from an endpoint that accepts authentication are cached per entity that the callback authenticates as, so that an answer given to one entity is never given to another. `PrivateKeyJwtAuthentication` names its entity; a callback of the application's own names it with `getEntityId()`, and if it does not, its responses are cached as for a client without authentication.

<a name="caching"></a>
## 7. Caching

When the client is given a cache store, it caches its responses, refreshes them before they expire, and does not ask an endpoint that has failed again until a retry delay has passed. The cache mode can be set per endpoint, and `withCacheMode` gives a client where all calls use another mode. See [Caching](caching.html).

<a name="errors"></a>
## 8. Errors

A failed call throws a `FederationFetchException`, whose `FetchError` tells why:

- `HTTP_STATUS` – the endpoint answered with another status than 200. The `error` code of an error response (OpenID Federation 1.0, Section 8.9), such as `not_found` or `unsupported_parameter`, is given by `errorCode()`, and the code and `error_description` are in the message.
- `TIMEOUT` and `CONNECTION_ERROR` – the endpoint could not be reached in time, or not at all.
- `NO_ENDPOINT` – a shortcut method found no usable endpoint in the Entity Configuration of the entity.
- `AUTHENTICATION_REQUIRED` – the endpoint requires client authentication, and the callback could not give it. No request was sent.
- `INVALID_RESPONSE` – the response could not be parsed, had the wrong type, was an Entity Configuration of another entity, or the `ec_location` was not an `https` URL or a data URL.

A response with another `Content-Type` than the one given by the specification is used anyway, and this is logged at INFO.

Each call, with its outcome and duration, is also published as an event to the listeners given to the client builder with `listeners(...)`, see [Events and Audit Logging](events.html).

<a name="logging-the-requests-and-responses"></a>
## 9. Logging the Requests and Responses

At DEBUG, the client logs each request with its URL, and the status and duration of each response, together with its use of the cache. At TRACE, it also logs what is sent and received: the form parameters of a POST, including a `client_assertion`, and the body of each response. A JWT is shown with its header and payload decoded, and JSON is pretty-printed. Turn on TRACE for `se.swedenconnect.oidf.base.client.AbstractFederationClient` while investigating a problem with a federation service.

<a name="the-javanethttp-implementation"></a>
## 10. The java.net.http Implementation

[HttpClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/HttpClientFederationClient.java) uses the `HttpClient` of `java.net.http`. By default, it has a connect timeout of 5 seconds and a read timeout of 10 seconds, and follows redirects except from `https` to `http`. Other settings are made with its builder:

```java
FederationClient client = HttpClientFederationClient.builder()
    .connectTimeout(Duration.ofSeconds(3))
    .readTimeout(Duration.ofSeconds(5))
    .trustStore(trustStore)
    .build();
```

The builder sets the timeouts, and the trust store or an `SSLContext`. A proxy is used as the JVM's proxy settings say (`https.proxyHost`, `https.proxyPort`, `http.nonProxyHosts` and the corresponding `http.` properties); for a proxy of its own, give the client your own `HttpClient`. For tests, it can also turn off the check of host names, or trust any server with `trustAll()`. A warning is logged when either is used.

You can also give your own `HttpClient` to the builder. It is used as it is configured, and only the read timeout is set on each request.

<a name="the-apache-httpclient-implementation"></a>
## 11. The Apache HttpClient Implementation

[ApacheHttpClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/ApacheHttpClientFederationClient.java) uses Apache HttpClient 5. It is an optional dependency of `oidf-core`, so add it to your application:

```xml
<dependency>
  <groupId>org.apache.httpcomponents.client5</groupId>
  <artifactId>httpclient5</artifactId>
</dependency>
```

It has the same defaults and the same builder settings as the `java.net.http` implementation. You can also give your own `CloseableHttpClient`; it is then used as it is configured, and no other settings can be given. The client is closed with `close()`, which closes the `CloseableHttpClient` that the builder created, but not one you gave.

<a name="the-spring-restclient-implementation"></a>
## 12. The Spring RestClient Implementation

[RestClientFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-spring/src/main/java/se/swedenconnect/oidf/base/spring/client/RestClientFederationClient.java), in `oidf-spring`, uses Spring's `RestClient`. Its builder sets up the HTTP client the way Spring Boot does: a `ClientHttpRequestFactoryBuilder` creates it from `HttpClientSettings`. By default these are `ClientHttpRequestFactoryBuilder.detect()`, which picks the HTTP library on the class path, and `HttpClientSettings.defaults()`. In a Spring Boot application, give it the application's own beans, so that the federation client is set up like the application's other HTTP clients:

```java
FederationClient client = RestClientFederationClient.builder()
    .requestFactoryBuilder(requestFactoryBuilder)
    .httpClientSettings(httpClientSettings)
    .sslBundle(sslBundles.getBundle("federation"))
    .cacheStore(cacheStore)
    .build();
```

The builder has the same settings as the other implementations, except a proxy, and adds the SSL bundle. Its settings are put on top of the `HttpClientSettings`: its timeouts if they are set, its TLS settings, and redirects, which are always followed. A trust store, an `SSLContext` or trust all is turned into an SSL bundle.

A proxy is set up as for any HTTP client in Spring: with the JVM's proxy settings, which Spring applies to all HTTP libraries except Jetty, or on the `ClientHttpRequestFactoryBuilder`.

Some TLS settings cannot be applied to every HTTP library. These are then configured on the `ClientHttpRequestFactoryBuilder` instead:

- Turning off host name verification, which trust all also does, is applied to the HTTP clients of the JDK and Apache HttpClient. Other HTTP libraries, such as Jetty and Reactor Netty, still check host names.
- Reactor Netty cannot use an `SSLContext`, so for Reactor Netty an `SSLContext` and trust all are not applied. Give the TLS settings as a trust store or an SSL bundle.

A setting that is not applied is logged at WARN, and leaves the connection checked more strictly than asked for.

You can also create the federation client with a `RestClient` that you have configured yourself. It is then used as it is configured.

<a name="another-http-stack"></a>
## 13. Another HTTP Stack

To use another HTTP library, extend [AbstractFederationClient](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/AbstractFederationClient.java) and implement `get` and `postForm`. They make the HTTP call and return the status, the `Content-Type` and the body. `postForm` also sends the extra headers it is given, which a client authentication may need. A failed call throws an `IOException`; a timeout is told by a `HttpTimeoutException` or `SocketTimeoutException`, also as a cause. The base class does the rest. For a builder with the same settings as the other implementations, extend [AbstractFederationClientBuilder](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-core/src/main/java/se/swedenconnect/oidf/base/client/AbstractFederationClientBuilder.java) and create the HTTP client from its settings.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
