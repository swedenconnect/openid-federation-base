![Logo](images/sweden-connect.png)

# Trust Chains and Local Resolution

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Metadata Policy

A Subordinate Statement may hold a metadata policy that its superior applies to the metadata of the subordinate (OpenID Federation 1.0, [Section 6.1](https://openid.net/specs/openid-federation-1_0.html#section-6.1)). The policies of all Subordinate Statements in a trust chain are combined, and the combined policy is applied to the metadata in the subject's Entity Configuration.

The `nimbus-addons` module holds metadata policy operators for the Nimbus OAuth 2.0 SDK, in the package [se.swedenconnect.oidf.base.nimbus.policy](https://github.com/swedenconnect/openid-federation-base/tree/main/nimbus-addons/src/main/java/se/swedenconnect/oidf/base/nimbus/policy). They replace the standard operators of the SDK, except `essential`, and are used with the SDK's `MetadataPolicy` class.

### Why the Nimbus operators are replaced

The operators of the Nimbus SDK differ from the specification in several ways:

| Operator | The Nimbus SDK | The operators of `nimbus-addons` |
|---|---|---|
| `value` | Does not accept `null`, which removes the parameter, or arrays of other values than strings. | Accepts all JSON values, including `null`. |
| `one_of` | Accepts strings only. Merging two operators with no common value gives an empty set. | Accepts strings, numbers and booleans. The specification does not list booleans, but they are used in practice, for example `"require_auth_time": { "one_of": [true] }`. Merging two operators with no common value is a policy error. |
| `subset_of` | Removes the parameter when the intersection is empty. With `essential` set to `true` this gives a policy error, where the specification gives an empty array (Table 1 in Section 6.1.3.1.8). | Gives an empty array when the intersection is empty. |
| `add`, `subset_of`, `superset_of` | Accept arrays of strings only. | Accept arrays of strings, numbers and JSON objects. |
| `default` | Does not accept numbers or arrays of other values than strings. | Accepts strings, numbers, booleans and arrays. |

The SDK also checks the combinations of operators in a policy against an earlier draft of the specification, where for example `value` could only be combined with `essential`. `ExtendedPolicyOperationCombinationValidator` checks the combinations of the final specification instead.

The SDK fails on every operator it does not understand. The specification says that such operators are ignored, unless they are listed in the `metadata_policy_crit` claim of the Subordinate Statement.

Finally, the SDK does not handle the `scope` parameter, a string of space-separated values, as an array of strings, which the specification requires (Section 6.1.3.1.8). A policy such as `"scope": { "subset_of": ["openid", "profile"] }` therefore gives a policy error with the SDK.

### Parsing, combining and applying a policy

Parse the policy for one entity type with `ExtendedMetadataPolicy`, passing the `metadata_policy_crit` claim of the statement. Operators that are not understood are ignored, unless they are listed there.

```java
MetadataPolicy policy = ExtendedMetadataPolicy.parse(rpPolicy, metadataPolicyCrit);
```

Combine the policies of a trust chain with the SDK, using `ExtendedPolicyOperationCombinationValidator`, and apply the result with `ExtendedMetadataPolicy`, which handles `scope` as an array of strings:

```java
MetadataPolicy combined = MetadataPolicy.combine(policies, new ExtendedPolicyOperationCombinationValidator());
Map<String, Object> metadata = ExtendedMetadataPolicy.apply(combined, rpMetadata);
```

A policy that cannot be parsed gives a `ParseException`. Operators that cannot be combined or merged, or metadata that does not comply with the policy, give a `PolicyViolationException`.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
