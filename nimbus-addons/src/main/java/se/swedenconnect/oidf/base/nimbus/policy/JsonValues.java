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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Comparison and copying of JSON values. Numbers are equal when they have the same numeric value, regardless of their
 * Java type, also inside arrays and objects.
 *
 * @author Martin Lindström
 * @author Felix Hellman
 */
final class JsonValues {

  // Hidden
  private JsonValues() {
  }

  /**
   * Tells whether two JSON values are equal.
   *
   * @param first the first value
   * @param second the second value
   * @return {@code true} if the values are equal
   */
  static boolean equal(final @Nullable Object first, final @Nullable Object second) {
    if (first instanceof final Number a && second instanceof final Number b) {
      return new BigDecimal(a.toString()).compareTo(new BigDecimal(b.toString())) == 0;
    }
    if (first instanceof final List<?> a && second instanceof final List<?> b) {
      if (a.size() != b.size()) {
        return false;
      }
      for (int i = 0; i < a.size(); i++) {
        if (!equal(a.get(i), b.get(i))) {
          return false;
        }
      }
      return true;
    }
    if (first instanceof final Map<?, ?> a && second instanceof final Map<?, ?> b) {
      if (!a.keySet().equals(b.keySet())) {
        return false;
      }
      for (final Map.Entry<?, ?> entry : a.entrySet()) {
        if (!equal(entry.getValue(), b.get(entry.getKey()))) {
          return false;
        }
      }
      return true;
    }
    return Objects.equals(first, second);
  }

  /**
   * Tells whether a value is a JSON string, number or object, the types allowed in the arrays of the {@code add},
   * {@code subset_of} and {@code superset_of} operators.
   *
   * @param value the value
   * @return {@code true} if the value is a string, number or object
   */
  static boolean isArrayItem(final @Nullable Object value) {
    return value instanceof String || value instanceof Number || value instanceof Map<?, ?>;
  }

  /**
   * Tells whether a collection holds a value.
   *
   * @param values the collection
   * @param value the value to look for
   * @return {@code true} if the value is in the collection
   */
  static boolean contains(final @NonNull Collection<?> values, final @Nullable Object value) {
    return values.stream().anyMatch(item -> equal(item, value));
  }

  /**
   * Tells whether a collection holds all values of another collection.
   *
   * @param values the collection
   * @param required the values to look for
   * @return {@code true} if all values are in the collection
   */
  static boolean containsAll(final @NonNull Collection<?> values, final @NonNull Collection<?> required) {
    return required.stream().allMatch(item -> contains(values, item));
  }

  /**
   * Gives the union of two lists. The values of the first list come first, and a value is not added twice.
   *
   * @param first the first list
   * @param second the second list
   * @return the union
   */
  static @NonNull List<Object> union(final @NonNull List<?> first, final @NonNull List<?> second) {
    final List<Object> union = new ArrayList<>();
    for (final Object item : first) {
      if (!contains(union, item)) {
        union.add(item);
      }
    }
    for (final Object item : second) {
      if (!contains(union, item)) {
        union.add(item);
      }
    }
    return union;
  }

  /**
   * Gives the values of a list that are also in another list, in the order of the first list.
   *
   * @param values the list
   * @param allowed the values to keep
   * @return the intersection, possibly empty
   */
  static @NonNull List<Object> intersection(final @NonNull List<?> values, final @NonNull Collection<?> allowed) {
    final List<Object> intersection = new ArrayList<>();
    for (final Object item : values) {
      if (contains(allowed, item) && !contains(intersection, item)) {
        intersection.add(item);
      }
    }
    return intersection;
  }

  /**
   * Returns a JSON value as a list. A list is returned as it is, {@code null} gives an empty list and any other value
   * gives a list with that value.
   *
   * @param value the value
   * @return the value as a list
   */
  static @NonNull List<?> asList(final @Nullable Object value) {
    if (value == null) {
      return List.of();
    }
    return value instanceof final List<?> list ? list : List.of(value);
  }

  /**
   * Copies a JSON value, so that a list held by an operation cannot be changed from outside.
   *
   * @param value the value
   * @return a copy of a list, or the value itself
   */
  static @Nullable Object copy(final @Nullable Object value) {
    return value instanceof final List<?> list ? new ArrayList<Object>(list) : value;
  }

}
