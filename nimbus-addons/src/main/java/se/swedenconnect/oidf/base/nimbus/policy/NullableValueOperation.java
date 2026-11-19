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
import java.util.Map;

/**
 * The {@code value} operator of OpenID Federation 1.0, Section 6.1.3.1.1, for values of any JSON type, including
 * {@code null}. A {@code null} value removes the metadata parameter.
 * <p>
 * The {@code value} operator of the Nimbus SDK does not accept {@code null}, arrays of other values than strings, or
 * merging of JSON object values.
 * </p>
 *
 * @author Martin Lindström
 * @author Felix Hellman
 */
public class NullableValueOperation implements UntypedOperation {

  /** The operation name. */
  public static final OperationName NAME = new OperationName("value");

  /** The configured value. */
  private @Nullable Object value;

  /**
   * Configures the value.
   *
   * @param value the value, {@code null} if the metadata parameter is to be removed
   */
  public void configure(final @Nullable Object value) {
    this.value = JsonValues.copy(value);
  }

  /**
   * Gets the configured value.
   *
   * @return the value, {@code null} if the metadata parameter is to be removed
   */
  public @Nullable Object getValue() {
    return JsonValues.copy(this.value);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull OperationName getOperationName() {
    return NAME;
  }

  /** {@inheritDoc} */
  @Override
  public void parseConfiguration(final @Nullable Object jsonEntity) throws ParseException {
    this.configure(jsonEntity);
  }

  /** {@inheritDoc} */
  @Override
  public Map.@NonNull Entry<String, Object> toJSONObjectEntry() {
    return new AbstractMap.SimpleEntry<>(NAME.getValue(), JsonValues.copy(this.value));
  }

  /**
   * Merges this operation with another {@code value} operation. The values must be equal (OpenID Federation 1.0,
   * Section 6.1.3.1.1).
   */
  @Override
  public @NonNull PolicyOperation merge(final @NonNull PolicyOperation other) throws PolicyViolationException {
    if (!(other instanceof final NullableValueOperation otherValue)) {
      throw new PolicyViolationException("Cannot merge value with " + other.getOperationName().getValue());
    }
    if (!JsonValues.equal(this.value, otherValue.value)) {
      throw new PolicyViolationException("Cannot merge value %s with %s".formatted(this.value, otherValue.value));
    }
    final NullableValueOperation merged = new NullableValueOperation();
    merged.configure(this.value);
    return merged;
  }

  /**
   * Returns the configured value, whatever the metadata parameter value is.
   */
  @Override
  public @Nullable Object apply(final @Nullable Object value) {
    return JsonValues.copy(this.value);
  }

}
