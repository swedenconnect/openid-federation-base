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
package se.swedenconnect.oidf.base.trust;

import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.trust.resolution.MetadataResolutionException;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link TrustErrorCodes}.
 *
 * @author Martin Lindström
 */
class TrustErrorCodesTest {

  @Test
  void codesHaveTheirFormAndDifferFromTheCoreCodes() {
    final List<String> codes = codes(TrustErrorCodes.class);
    assertThat(codes).isNotEmpty()
        .allSatisfy(code -> assertThat(code).matches("error\\.oidf\\.[a-z]+(-[a-z]+)*"));
    final List<String> all = new ArrayList<>(codes);
    all.addAll(codes(ErrorCodes.class));
    assertThat(all).doesNotHaveDuplicates();
  }

  @Test
  void exceptionsWithFixedCodes() {
    assertThat(new MetadataResolutionException("Bad").getErrorCode())
        .isEqualTo(TrustErrorCodes.METADATA_RESOLUTION_FAILED);
    assertThat(new TrustChainException("None", List.of(), false).getErrorCode())
        .isEqualTo(TrustErrorCodes.NO_TRUST_CHAIN);
    assertThat(new TrustChainException("None", List.of(), true).getErrorCode())
        .isEqualTo(TrustErrorCodes.REQUEST_LIMIT_REACHED);
  }

  /**
   * Gives the values of the string constants of a class.
   *
   * @param type the class
   * @return the values
   */
  private static List<String> codes(final Class<?> type) {
    return Arrays.stream(type.getFields())
        .filter(f -> Modifier.isStatic(f.getModifiers()) && f.getType() == String.class)
        .map(TrustErrorCodesTest::value)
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
