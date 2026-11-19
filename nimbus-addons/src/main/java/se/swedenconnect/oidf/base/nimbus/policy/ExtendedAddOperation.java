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
 * The {@code add} operator of OpenID Federation 1.0, Section 6.1.3.1.2, for arrays of strings, numbers and JSON
 * objects.
 *
 * @author Martin Lindström
 */
public class ExtendedAddOperation extends AbstractArrayOperation {

  /** The operation name. */
  public static final OperationName NAME = new OperationName("add");

  /** {@inheritDoc} */
  @Override
  public @NonNull OperationName getOperationName() {
    return NAME;
  }

  /**
   * Merges this operation with another {@code add} operation. The result is the union of the values.
   */
  @Override
  public @NonNull PolicyOperation merge(final @NonNull PolicyOperation other) throws PolicyViolationException {
    if (!(other instanceof final ExtendedAddOperation otherAdd)) {
      throw new PolicyViolationException("Cannot merge add with " + other.getOperationName().getValue());
    }
    final ExtendedAddOperation merged = new ExtendedAddOperation();
    merged.configure(JsonValues.union(this.getValues(), otherAdd.getValues()));
    return merged;
  }

  /**
   * Adds the configured values that are not already present. An absent parameter is set to the configured values.
   */
  @Override
  public @NonNull Object apply(final @Nullable Object value) throws PolicyViolationException {
    if (value == null) {
      return this.getValues();
    }
    return JsonValues.union(this.requireArray(value), this.getValues());
  }

}
