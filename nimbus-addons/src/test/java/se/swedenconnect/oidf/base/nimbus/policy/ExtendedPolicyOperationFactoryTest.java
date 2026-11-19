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
import com.nimbusds.openid.connect.sdk.federation.policy.operations.EssentialOperation;
import com.nimbusds.openid.connect.sdk.federation.policy.operations.PolicyOperationFactory;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link ExtendedPolicyOperationFactory}.
 *
 * @author Martin Lindström
 */
class ExtendedPolicyOperationFactoryTest {

  private final ExtendedPolicyOperationFactory factory = new ExtendedPolicyOperationFactory();

  @Test
  void createsExtendedOperations() {
    assertThat(this.factory.createForName(new OperationName("value"))).isInstanceOf(NullableValueOperation.class);
    assertThat(this.factory.createForName(new OperationName("add"))).isInstanceOf(ExtendedAddOperation.class);
    assertThat(this.factory.createForName(new OperationName("default")))
        .isInstanceOf(ExtendedDefaultOperation.class);
    assertThat(this.factory.createForName(new OperationName("one_of"))).isInstanceOf(ExtendedOneOfOperation.class);
    assertThat(this.factory.createForName(new OperationName("subset_of")))
        .isInstanceOf(ExtendedSubsetOfOperation.class);
    assertThat(this.factory.createForName(new OperationName("superset_of")))
        .isInstanceOf(ExtendedSupersetOfOperation.class);
  }

  @Test
  void createsEssentialWithNimbus() {
    assertThat(this.factory.createForName(new OperationName("essential"))).isInstanceOf(EssentialOperation.class);
  }

  @Test
  void unknownOperation() {
    assertThat(this.factory.createForName(new OperationName("regexp"))).isNull();
  }

  @Test
  void usesGivenDelegate() {
    final PolicyOperationFactory delegate = Mockito.mock(PolicyOperationFactory.class);
    final EssentialOperation essential = new EssentialOperation();
    Mockito.when(delegate.createForName(new OperationName("essential"))).thenReturn(essential);

    final ExtendedPolicyOperationFactory custom = new ExtendedPolicyOperationFactory(delegate);
    assertThat(custom.createForName(new OperationName("essential"))).isSameAs(essential);
    assertThat(custom.createForName(new OperationName("value"))).isInstanceOf(NullableValueOperation.class);
  }

}
