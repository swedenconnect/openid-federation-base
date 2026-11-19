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

import com.nimbusds.openid.connect.sdk.federation.policy.language.OperationName;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyOperation;
import com.nimbusds.openid.connect.sdk.federation.policy.language.PolicyViolationException;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * The {@code superset_of} operator of OpenID Federation 1.0, Section 6.1.3.1.6, for arrays of strings, numbers and
 * JSON objects.
 *
 * @author Martin Lindström
 */
public class ExtendedSupersetOfOperation extends AbstractArrayOperation {

  /** The operation name. */
  public static final OperationName NAME = new OperationName("superset_of");

  /** {@inheritDoc} */
  @Override
  public @NonNull OperationName getOperationName() {
    return NAME;
  }

  /**
   * Merges this operation with another {@code superset_of} operation. The result is the union of the values.
   */
  @Override
  public @NonNull PolicyOperation merge(final @NonNull PolicyOperation other) throws PolicyViolationException {
    if (!(other instanceof final ExtendedSupersetOfOperation otherSupersetOf)) {
      throw new PolicyViolationException("Cannot merge superset_of with " + other.getOperationName().getValue());
    }
    final ExtendedSupersetOfOperation merged = new ExtendedSupersetOfOperation();
    merged.configure(JsonValues.union(this.getValues(), otherSupersetOf.getValues()));
    return merged;
  }

  /**
   * Checks that a present parameter holds all configured values. An absent parameter stays absent.
   */
  @Override
  public @Nullable Object apply(final @Nullable Object value) throws PolicyViolationException {
    if (value == null) {
      return null;
    }
    final List<?> values = this.requireArray(value);
    if (!JsonValues.containsAll(values, this.getValues())) {
      throw new PolicyViolationException("%s is not a superset of %s".formatted(values, this.getValues()));
    }
    return value;
  }

}
