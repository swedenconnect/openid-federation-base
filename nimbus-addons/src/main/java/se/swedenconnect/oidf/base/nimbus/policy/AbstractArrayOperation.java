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
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import com.nimbusds.openid.connect.sdk.federation.policy.language.UntypedOperation;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Base class for the operators that are configured with an array and act on array metadata parameters
 * ({@code add}, {@code subset_of} and {@code superset_of}). The arrays may hold strings, numbers and JSON objects
 * (OpenID Federation 1.0, Sections 6.1.3.1.2, 6.1.3.1.5 and 6.1.3.1.6). The corresponding operators of the Nimbus SDK
 * accept arrays of strings only.
 *
 * @author Martin Lindström
 */
public abstract class AbstractArrayOperation implements UntypedOperation {

  /** The configured values. */
  private @NonNull List<Object> values = List.of();

  /**
   * Configures the values.
   *
   * @param values the values (strings, numbers or JSON objects)
   */
  public void configure(final @NonNull List<?> values) {
    this.values = new ArrayList<>(values);
  }

  /**
   * Gets the configured values.
   *
   * @return the values
   */
  public @NonNull List<Object> getValues() {
    return new ArrayList<>(this.values);
  }

  /**
   * Parses the configuration, which must be an array of strings, numbers and JSON objects.
   */
  @Override
  public void parseConfiguration(final @Nullable Object jsonEntity) throws ParseException {
    if (!(jsonEntity instanceof final List<?> list)) {
      throw new ParseException("The %s configuration must be a JSON array".formatted(this.getOperationName()));
    }
    if (!list.stream().allMatch(JsonValues::isArrayItem)) {
      throw new ParseException("The %s items must be strings, numbers or objects".formatted(this.getOperationName()));
    }
    this.configure(list);
  }

  /** {@inheritDoc} */
  @Override
  public Map.@NonNull Entry<String, Object> toJSONObjectEntry() {
    return new AbstractMap.SimpleEntry<>(this.getOperationName().getValue(), this.getValues());
  }

  /**
   * Returns a metadata parameter value as an array.
   *
   * @param value the metadata parameter value
   * @return the value as a list
   * @throws PolicyViolationException if the value is not an array
   */
  protected @NonNull List<?> requireArray(final @NonNull Object value) throws PolicyViolationException {
    if (!(value instanceof final List<?> list)) {
      throw new PolicyViolationException("%s requires an array".formatted(this.getOperationName()));
    }
    return list;
  }

}
