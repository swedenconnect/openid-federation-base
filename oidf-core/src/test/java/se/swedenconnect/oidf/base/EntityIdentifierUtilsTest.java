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
package se.swedenconnect.oidf.base;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link EntityIdentifierUtils}.
 *
 * @author Martin Lindström
 */
class EntityIdentifierUtilsTest {

  @ParameterizedTest
  @ValueSource(strings = {
      "https://example.com",
      "https://example.com/",
      "https://example.com:8443",
      "https://example.com/path/to/entity",
      "https://example.com:8443/path",
      "HTTPS://example.com"
  })
  void valid(final String value) throws Exception {
    assertThat(EntityIdentifierUtils.parse(value)).isEqualTo(new EntityID(value));
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "https://example.com?a=b",
      "https://example.com/path?a=b",
      "https://example.com/?",
      "https://example.com#frag",
      "https://example.com/path#",
      "https://user@example.com",
      "https://exa_mple.com",
      "ftp://example.com",
      "urn:example:entity",
      "example.com",
      "https:///path",
      "http://example.com",
      "http://localhost:8080/ta",
      ""
  })
  void invalid(final String value) {
    assertThatThrownBy(() -> EntityIdentifierUtils.parse(value))
        .isInstanceOf(InvalidEntityIdentifierException.class);
  }

  @Test
  void validateNimbusEntityId() {
    assertThatNoException().isThrownBy(() -> EntityIdentifierUtils.validate(new EntityID("https://example.com")));
    // The Nimbus EntityID accepts a query and a fragment
    final EntityID withQuery = new EntityID("https://example.com?a=b");
    assertThatThrownBy(() -> EntityIdentifierUtils.validate(withQuery))
        .isInstanceOf(InvalidEntityIdentifierException.class)
        .hasMessageContaining("query");
    final EntityID withFragment = new EntityID("https://example.com#a");
    assertThatThrownBy(() -> EntityIdentifierUtils.validate(withFragment))
        .isInstanceOf(InvalidEntityIdentifierException.class)
        .hasMessageContaining("fragment");
  }

  @Test
  void missingValue() {
    assertThatThrownBy(() -> EntityIdentifierUtils.parse(null))
        .isInstanceOf(InvalidEntityIdentifierException.class);
  }

  @Test
  void isValidationException() {
    assertThat(new InvalidEntityIdentifierException("x")).isInstanceOf(FederationValidationException.class)
        .isInstanceOf(FederationException.class);
  }

}
