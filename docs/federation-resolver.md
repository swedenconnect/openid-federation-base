![Logo](images/sweden-connect.png)

# Using a Federation Resolver

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Trusting the Resolver's Keys

A federation resolver signs its resolve responses with one of its Federation Entity Keys (OpenID Federation 1.0, [Section 8.3.2](https://openid.net/specs/openid-federation-1_0.html#section-8.3.2)). [ResolverTrustManager](https://github.com/swedenconnect/openid-federation-base/blob/main/oidf-resolver-client/src/main/java/se/swedenconnect/oidf/base/resolver/ResolverTrustManager.java) knows those keys, and handles a resolver changing them. One instance serves any number of resolvers; the resolver is given with each request.

```java
ResolverTrustManager trustManager = new ResolverTrustManager(client, null, null, clockSettings);
```

The keys of a resolver are found in this order:

1. Keys configured for the resolver, given to the constructor as `TrustedEntity` objects.
2. The configured keys of a trusted entity of the `EntityTrust`, when the resolver is one of them. This is the common setup where the Trust Anchor is also the resolver, and no further configuration is needed.
3. Keys from a trust chain for the resolver: the chain in the `trust_chain` header of a response, if it ends at the requested Trust Anchor, or otherwise a chain built to any trusted entity of the `EntityTrust`.

Keys from a trust chain are trusted until the chain expires, after which a new chain is built, so that a key that the federation removes stops being trusted.

When a response is signed with a key that is not known, the resolver may have new keys. For configured keys and trusted entities, the resolver's Entity Configuration is fetched, checked with the known keys, and the new keys are taken from it, as in a key rollover (Section 11.2). Otherwise a new trust chain is built. A key that is still not known is logged at WARN, and the response is rejected.

`loadKeys` obtains the keys of a resolver right away, instead of at its first response, for example when the application starts.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
