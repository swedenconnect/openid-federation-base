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

/**
 * The {@code subset_of} operator of OpenID Federation 1.0, Section 6.1.3.1.5, for arrays of strings, numbers and JSON
 * objects.
 * <p>
 * A present metadata parameter is assigned the intersection of its values and the operator values, and the
 * intersection may be an empty array. The {@code subset_of} operator of the Nimbus SDK instead removes the parameter
 * when the intersection is empty, which together with {@code essential} set to {@code true} gives a policy error where
 * the specification gives an empty array (Table 1 in Section 6.1.3.1.8).
 * </p>
 *
 * @author Martin Lindström
 */
public class ExtendedSubsetOfOperation extends AbstractArrayOperation {

  /** The operation name. */
  public static final OperationName NAME = new OperationName("subset_of");

  /** {@inheritDoc} */
  @Override
  public @NonNull OperationName getOperationName() {
    return NAME;
  }

  /**
   * Merges this operation with another {@code subset_of} operation. The result is the intersection of the values,
   * which may be empty.
   */
  @Override
  public @NonNull PolicyOperation merge(final @NonNull PolicyOperation other) throws PolicyViolationException {
    if (!(other instanceof final ExtendedSubsetOfOperation otherSubsetOf)) {
      throw new PolicyViolationException("Cannot merge subset_of with " + other.getOperationName().getValue());
    }
    final ExtendedSubsetOfOperation merged = new ExtendedSubsetOfOperation();
    merged.configure(JsonValues.intersection(this.getValues(), otherSubsetOf.getValues()));
    return merged;
  }

  /**
   * Assigns the intersection of the parameter values and the configured values, possibly an empty array. An absent
   * parameter stays absent.
   */
  @Override
  public @Nullable Object apply(final @Nullable Object value) throws PolicyViolationException {
    if (value == null) {
      return null;
    }
    return JsonValues.intersection(this.requireArray(value), this.getValues());
  }

}
