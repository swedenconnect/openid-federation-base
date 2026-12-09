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

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link ErrorCodes} and the error codes of the exceptions.
 *
 * @author Martin Lindström
 */
class ErrorCodesTest {

  @Test
  void codesHaveTheirForm() {
    final List<String> codes = codes();
    assertThat(codes).isNotEmpty().doesNotHaveDuplicates()
        .allSatisfy(code -> assertThat(code).matches("error\\.oidf\\.[a-z]+(-[a-z]+)*"));
    assertThat(Arrays.stream(FetchError.Type.values()).map(FetchError.Type::getErrorCode))
        .doesNotHaveDuplicates()
        .allSatisfy(code -> assertThat(codes).contains(code));
  }

  @Test
  void codeOfAnException() {
    assertThat(ErrorCodes.of(new FederationValidationException(ErrorCodes.INVALID_JWT, "Bad")))
        .isEqualTo(ErrorCodes.INVALID_JWT);
    assertThat(ErrorCodes.of(new IllegalStateException("Unexpected"))).isEqualTo(ErrorCodes.GENERAL);
    assertThat(ErrorCodes.of(null)).isEqualTo(ErrorCodes.GENERAL);
  }

  @Test
  void exceptionsWithFixedCodes() {
    assertThat(new InvalidEntityIdentifierException("Bad").getErrorCode())
        .isEqualTo(ErrorCodes.INVALID_ENTITY_IDENTIFIER);
    assertThat(new FederationSigningException("Failed").getErrorCode()).isEqualTo(ErrorCodes.SIGNING_FAILED);
    assertThat(new FederationFetchException(FetchError.timeout("Slow")).getErrorCode())
        .isEqualTo(ErrorCodes.FETCH_TIMEOUT);
  }

  /**
   * Gives the values of the string constants of {@link ErrorCodes}.
   *
   * @return the values
   */
  private static List<String> codes() {
    return Arrays.stream(ErrorCodes.class.getFields())
        .filter(f -> Modifier.isStatic(f.getModifiers()) && f.getType() == String.class)
        .map(ErrorCodesTest::value)
        .toList();
  }

  /**
   * Gives the value of a static field.
   *
   * @param field the field
   * @return the value
   */
  private static String value(final Field field) {
    try {
      return (String) field.get(null);
    }
    catch (final IllegalAccessException e) {
      throw new IllegalStateException(e);
    }
  }

}
