![Logo](images/sweden-connect.png)

# Building Statements

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Metadata

Entity Configurations and Subordinate Statements carry metadata for each Entity Type of the subject (OpenID Federation 1.0, [Section 5](https://openid.net/specs/openid-federation-1_0.html#section-5)). The `nimbus-addons` module has a builder for each of the Entity Types `openid_relying_party`, `openid_provider` and `federation_entity`, in the package [se.swedenconnect.oidf.base.nimbus.metadata](https://github.com/swedenconnect/openid-federation-base/tree/main/nimbus-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/metadata).

| Builder | Entity Type | Builds |
|---|---|---|
| `RelyingPartyMetadataBuilder` | `openid_relying_party` | Nimbus `OIDCClientMetadata` |
| `OpenIdProviderMetadataBuilder` | `openid_provider` | Nimbus `OIDCProviderMetadata` |
| `FederationEntityMetadataBuilder` | `federation_entity` | `ExtendedFederationEntityMetadata` |

Each builder has methods for the parameters used in a federation, including the parameters that all Entity Types share, such as `organization_name`, `display_name`, `logo_uri` and `jwks`, and the OIDC Sweden parameters `organization_identifier` and the discovery parameters of the OpenID Provider. Any other parameter is set with `parameter(name, value)`.

Human-readable parameters can be given for a language, which gives a parameter name such as `display_name#sv`:

```java
Map<String, Object> metadata = new RelyingPartyMetadataBuilder()
    .clientName("Example service")
    .clientName("Exempeltjänst", "sv")
    .redirectUris(List.of(URI.create("https://rp.example.com/callback")))
    .tokenEndpointAuthMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
    .jwks(jwkSet)
    .toMap();
```

`toMap()` gives the metadata as JSON, for use in a statement, and checks nothing. This also works for partial metadata, such as the metadata that a superior adds in a Subordinate Statement. `build()` gives the metadata object and fails with an `IllegalStateException` if the Nimbus SDK finds a required parameter missing or a value invalid. For an OpenID Provider, the SDK requires `subject_types_supported` and one of `jwks`, `jwks_uri` and `signed_jwks_uri`.

The `FederationEntityMetadata` class of the Nimbus SDK follows an earlier draft of the specification. It lacks several endpoints and informational parameters, and drops parameters it does not know. `ExtendedFederationEntityMetadata` extends it with the parameters of the final specification and keeps other parameters as custom parameters.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
