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
import com.nimbusds.openid.connect.sdk.federation.policy.operations.DefaultPolicyOperationFactory;
import com.nimbusds.openid.connect.sdk.federation.policy.operations.PolicyOperationFactory;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Objects;

/**
 * Policy operation factory that creates the extended operators of this package for {@code value}, {@code add},
 * {@code default}, {@code one_of}, {@code subset_of} and {@code superset_of}. Other operations, such as
 * {@code essential}, are created by a delegate.
 * <p>
 * Use it together with {@link ExtendedPolicyOperationCombinationValidator}, or parse policies with
 * {@link ExtendedMetadataPolicy}, which uses both.
 * </p>
 *
 * @author Martin Lindström
 * @author Felix Hellman
 */
public class ExtendedPolicyOperationFactory implements PolicyOperationFactory {

  /** Creates the operations that are not extended. */
  private final PolicyOperationFactory delegate;

  /**
   * Constructor using {@link DefaultPolicyOperationFactory} as delegate.
   */
  public ExtendedPolicyOperationFactory() {
    this(new DefaultPolicyOperationFactory());
  }

  /**
   * Constructor.
   *
   * @param delegate creates the operations that are not extended
   */
  public ExtendedPolicyOperationFactory(final @NonNull PolicyOperationFactory delegate) {
    this.delegate = Objects.requireNonNull(delegate, "delegate must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public @Nullable PolicyOperation createForName(final @NonNull OperationName name) {
    if (NullableValueOperation.NAME.equals(name)) {
      return new NullableValueOperation();
    }
    if (ExtendedAddOperation.NAME.equals(name)) {
      return new ExtendedAddOperation();
    }
    if (ExtendedDefaultOperation.NAME.equals(name)) {
      return new ExtendedDefaultOperation();
    }
    if (ExtendedOneOfOperation.NAME.equals(name)) {
      return new ExtendedOneOfOperation();
    }
    if (ExtendedSubsetOfOperation.NAME.equals(name)) {
      return new ExtendedSubsetOfOperation();
    }
    if (ExtendedSupersetOfOperation.NAME.equals(name)) {
      return new ExtendedSupersetOfOperation();
    }
    return this.delegate.createForName(name);
  }

}
