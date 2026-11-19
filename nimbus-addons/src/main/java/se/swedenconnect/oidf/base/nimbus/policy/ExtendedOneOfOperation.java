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

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.federation.policy.language.OperationName;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyOperation;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.language.UntypedOperation;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * The {@code one_of} operator of OpenID Federation 1.0, Section 6.1.3.1.4, for strings, numbers and booleans. The
 * specification does not list booleans, but they are used in practice, for example for {@code require_auth_time}.
 * <p>
 * The {@code one_of} operator of the Nimbus SDK accepts strings only, and gives an empty set instead of a policy error
 * when two operators with no common values are merged.
 * </p>
 *
 * @author Martin Lindström
 * @author Felix Hellman
 */
public class ExtendedOneOfOperation implements UntypedOperation {

  /** The operation name. */
  public static final OperationName NAME = new OperationName("one_of");

  /** The allowed values. */
  private @NonNull List<Object> values = List.of();

  /**
   * Configures the allowed values.
   *
   * @param values the allowed values (strings, numbers or booleans)
   */
  public void configure(final @NonNull List<?> values) {
    this.values = new ArrayList<>(values);
  }

  /**
   * Gets the allowed values.
   *
   * @return the allowed values
   */
  public @NonNull List<Object> getValues() {
    return new ArrayList<>(this.values);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull OperationName getOperationName() {
    return NAME;
  }

  /**
   * Parses the configuration, which must be an array of strings, numbers and booleans.
   */
  @Override
  public void parseConfiguration(final @Nullable Object jsonEntity) throws ParseException {
    if (!(jsonEntity instanceof final List<?> list)) {
      throw new ParseException("The one_of configuration must be a JSON array");
    }
    final boolean allScalars = list.stream()
        .allMatch(item -> item instanceof String || item instanceof Number || item instanceof Boolean);
    if (!allScalars) {
      throw new ParseException("The one_of items must be strings, numbers or booleans");
    }
    this.configure(list);
  }

  /** {@inheritDoc} */
  @Override
  public Map.@NonNull Entry<String, Object> toJSONObjectEntry() {
    return new AbstractMap.SimpleEntry<>(NAME.getValue(), new ArrayList<>(this.values));
  }

  /**
   * Merges this operation with another {@code one_of} operation. The result is the intersection of the values, and an
   * empty intersection is a policy error (OpenID Federation 1.0, Section 6.1.3.1.4).
   */
  @Override
  public @NonNull PolicyOperation merge(final @NonNull PolicyOperation other) throws PolicyViolationException {
    if (!(other instanceof final ExtendedOneOfOperation otherOneOf)) {
      throw new PolicyViolationException("Cannot merge one_of with " + other.getOperationName().getValue());
    }
    final List<Object> intersection = this.values.stream()
        .filter(item -> JsonValues.contains(otherOneOf.values, item))
        .toList();
    if (intersection.isEmpty()) {
      throw new PolicyViolationException("Merging one_of values %s and %s gives an empty set"
          .formatted(this.values, otherOneOf.values));
    }
    final ExtendedOneOfOperation merged = new ExtendedOneOfOperation();
    merged.configure(intersection);
    return merged;
  }

  /**
   * Checks that a present metadata parameter has one of the allowed values. An absent parameter is accepted.
   */
  @Override
  public @Nullable Object apply(final @Nullable Object value) throws PolicyViolationException {
    if (value == null) {
      return null;
    }
    if (value instanceof Collection<?> || value instanceof Map<?, ?>) {
      throw new PolicyViolationException("one_of requires a single value");
    }
    if (!JsonValues.contains(this.values, value)) {
      throw new PolicyViolationException("%s is not one of %s".formatted(value, this.values));
    }
    return value;
  }

}
