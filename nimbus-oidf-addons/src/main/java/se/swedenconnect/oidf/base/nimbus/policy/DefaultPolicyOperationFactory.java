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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Policy operation factory that creates the operators of this package for {@code value}, {@code add},
 * {@code default}, {@code one_of}, {@code subset_of} and {@code superset_of}, which follow OpenID Federation 1.0.
 * Other operations, such as {@code essential}, are created by the Nimbus SDK's
 * {@link com.nimbusds.openid.connect.sdk.federation.policy.operations.DefaultPolicyOperationFactory}, which this class
 * extends. To support more operators, extend this class.
 * <p>
 * Use it together with {@link DefaultPolicyOperationCombinationValidator}, or parse policies with
 * {@link MetadataPolicy}, which uses both.
 * </p>
 *
 * @author Martin Lindström
 * @author Felix Hellman
 */
public class DefaultPolicyOperationFactory
    extends com.nimbusds.openid.connect.sdk.federation.policy.operations.DefaultPolicyOperationFactory {

  /** {@inheritDoc} */
  @Override
  public @Nullable PolicyOperation createForName(final @NonNull OperationName name) {
    if (ValueOperation.NAME.equals(name)) {
      return new ValueOperation();
    }
    if (AddOperation.NAME.equals(name)) {
      return new AddOperation();
    }
    if (DefaultOperation.NAME.equals(name)) {
      return new DefaultOperation();
    }
    if (OneOfOperation.NAME.equals(name)) {
      return new OneOfOperation();
    }
    if (SubsetOfOperation.NAME.equals(name)) {
      return new SubsetOfOperation();
    }
    if (SupersetOfOperation.NAME.equals(name)) {
      return new SupersetOfOperation();
    }
    return super.createForName(name);
  }

}
