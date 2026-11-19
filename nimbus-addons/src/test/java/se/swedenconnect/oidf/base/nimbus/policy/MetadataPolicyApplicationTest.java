/*
 * Copyright 2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.oidf.base.nimbus.policy;

import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.federation.policy.MetadataPolicy;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests that metadata policies with the extended operators are parsed, combined and applied by the Nimbus SDK
 * ({@link MetadataPolicy#apply(JSONObject)}).
 *
 * @author Martin Lindström
 */
class MetadataPolicyApplicationTest {

  private static final String RP_POLICY = """
      {
        "token_endpoint_auth_method": {
          "essential": true,
          "one_of": ["private_key_jwt"]
        },
        "subject_type": {
          "default": "public",
          "one_of": ["public", "pairwise"]
        },
        "client_registration_types": {
          "value": null
        },
        "https://id.oidc.se/param/userMessageSupported": {
          "one_of": [true]
        }
      }""";

  private static final String OP_POLICY = """
      {
        "code_challenge_methods_supported": {
          "essential": true,
          "subset_of": ["S256"],
          "superset_of": ["S256"]
        },
        "claims_parameter_supported": {
          "value": true
        },
        "request_parameter_supported": {
          "value": true
        },
        "request_uri_parameter_supported": {
          "essential": true
        },
        "client_registration_types_supported": {
          "default": ["automatic"]
        }
      }""";

  @Test
  void relyingPartyMetadata() throws Exception {
    final JSONObject result = policy(RP_POLICY).apply(json("""
        {
          "redirect_uris": ["https://rp.example.com/cb"],
          "token_endpoint_auth_method": "private_key_jwt",
          "client_registration_types": ["automatic"],
          "https://id.oidc.se/param/userMessageSupported": true
        }"""));

    assertThat(result).isEqualTo(json("""
        {
          "redirect_uris": ["https://rp.example.com/cb"],
          "token_endpoint_auth_method": "private_key_jwt",
          "subject_type": "public",
          "https://id.oidc.se/param/userMessageSupported": true
        }"""));
  }

  @Test
  void relyingPartyMetadataViolations() throws Exception {
    final MetadataPolicy policy = policy(RP_POLICY);
    assertThatThrownBy(() -> policy.apply(json("""
        { "subject_type": "public" }"""))).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> policy.apply(json("""
        { "token_endpoint_auth_method": "client_secret_basic" }"""))).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> policy.apply(json("""
        { "token_endpoint_auth_method": "private_key_jwt", "subject_type": "other" }""")))
        .isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> policy.apply(json("""
        {
          "token_endpoint_auth_method": "private_key_jwt",
          "https://id.oidc.se/param/userMessageSupported": false
        }"""))).isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void openIdProviderMetadata() throws Exception {
    final JSONObject result = policy(OP_POLICY).apply(json("""
        {
          "issuer": "https://op.example.com",
          "code_challenge_methods_supported": ["S256"],
          "claims_parameter_supported": false,
          "request_uri_parameter_supported": true
        }"""));

    assertThat(result).isEqualTo(json("""
        {
          "issuer": "https://op.example.com",
          "code_challenge_methods_supported": ["S256"],
          "claims_parameter_supported": true,
          "request_parameter_supported": true,
          "request_uri_parameter_supported": true,
          "client_registration_types_supported": ["automatic"]
        }"""));
  }

  @Test
  void openIdProviderMetadataViolations() throws Exception {
    final MetadataPolicy policy = policy(OP_POLICY);
    assertThatThrownBy(() -> policy.apply(json("""
        { "request_uri_parameter_supported": true }"""))).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> policy.apply(json("""
        { "code_challenge_methods_supported": ["plain"], "request_uri_parameter_supported": true }""")))
        .isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> policy.apply(json("""
        { "code_challenge_methods_supported": ["S256"] }"""))).isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void nullValueIsKeptInPolicyJson() throws Exception {
    final JSONObject entry = (JSONObject) policy(RP_POLICY).toJSONObject().get("client_registration_types");
    assertThat(entry).containsKey("value");
    assertThat(entry.get("value")).isNull();
  }

  @Test
  void combinedPolicies() throws Exception {
    final MetadataPolicy superior = policy("""
        {
          "subject_type": { "one_of": ["public", "pairwise"] },
          "client_registration_types": { "value": null },
          "https://id.oidc.se/param/userMessageSupported": { "one_of": [true, false] }
        }""");
    final MetadataPolicy subordinate = policy("""
        {
          "subject_type": { "one_of": ["pairwise"], "essential": true },
          "client_registration_types": { "value": null },
          "https://id.oidc.se/param/userMessageSupported": { "one_of": [true] }
        }""");
    final MetadataPolicy combined = MetadataPolicy.combine(List.of(superior, subordinate),
        new ExtendedPolicyOperationCombinationValidator());

    assertThat(combined.apply(json("""
        { "subject_type": "pairwise", "client_registration_types": ["explicit"] }""")))
        .isEqualTo(json("""
            { "subject_type": "pairwise" }"""));
    assertThatThrownBy(() -> combined.apply(json("""
        { "subject_type": "public" }"""))).isInstanceOf(PolicyViolationException.class);
    assertThatThrownBy(() -> combined.apply(json("""
        { "subject_type": "pairwise", "https://id.oidc.se/param/userMessageSupported": false }""")))
        .isInstanceOf(PolicyViolationException.class);
  }

  @Test
  void combinedPoliciesWithNoCommonOneOfValue() throws Exception {
    final MetadataPolicy superior = policy("""
        { "https://id.oidc.se/param/userMessageSupported": { "one_of": [true] } }""");
    final MetadataPolicy subordinate = policy("""
        { "https://id.oidc.se/param/userMessageSupported": { "one_of": [false] } }""");
    assertThatThrownBy(() -> MetadataPolicy.combine(List.of(superior, subordinate),
        new ExtendedPolicyOperationCombinationValidator())).isInstanceOf(PolicyViolationException.class);
  }

  /**
   * The rows of Table 1 in OpenID Federation 1.0, Section 6.1.3.1.8.
   */
  @Test
  void essentialAndSubsetOf() throws Exception {
    for (final boolean essential : List.of(true, false)) {
      final MetadataPolicy policy = policy("""
          { "p": { "essential": %s, "subset_of": ["a", "b", "c"] } }""".formatted(essential));
      assertThat(policy.apply(json("""
          { "p": ["a", "e"] }"""))).isEqualTo(json("""
          { "p": ["a"] }"""));
      assertThat(policy.apply(json("""
          { "p": ["d", "e"] }"""))).isEqualTo(json("""
          { "p": [] }"""));
      if (essential) {
        assertThatThrownBy(() -> policy.apply(new JSONObject())).isInstanceOf(PolicyViolationException.class);
      }
      else {
        assertThat(policy.apply(new JSONObject())).isEmpty();
      }
    }
  }

  @Test
  void arraysOfNumbersAndNumberDefault() throws Exception {
    final MetadataPolicy policy = policy("""
        {
          "levels": { "add": [3], "subset_of": [1, 2, 3], "superset_of": [3] },
          "max_age": { "default": 3600 }
        }""");
    assertThat(policy.apply(json("""
        { "levels": [1, 4] }"""))).isEqualTo(json("""
        { "levels": [1, 3], "max_age": 3600 }"""));
    assertThatThrownBy(() -> policy.apply(json("""
        { "levels": "1" }"""))).isInstanceOf(PolicyViolationException.class);
  }

  private static MetadataPolicy policy(final String json) throws Exception {
    return ExtendedMetadataPolicy.parse(json(json));
  }

  private static JSONObject json(final String json) throws Exception {
    return JSONObjectUtils.parse(json);
  }

}
