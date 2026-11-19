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
import com.nimbusds.openid.connect.sdk.federation.policy.operations.EssentialOperation;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link DefaultPolicyOperationFactory}.
 *
 * @author Martin Lindström
 */
class DefaultPolicyOperationFactoryTest {

  private final DefaultPolicyOperationFactory factory = new DefaultPolicyOperationFactory();

  @Test
  void createsOperationsOfThisPackage() {
    assertThat(this.factory.createForName(new OperationName("value"))).isInstanceOf(ValueOperation.class);
    assertThat(this.factory.createForName(new OperationName("add"))).isInstanceOf(AddOperation.class);
    assertThat(this.factory.createForName(new OperationName("default")))
        .isInstanceOf(DefaultOperation.class);
    assertThat(this.factory.createForName(new OperationName("one_of"))).isInstanceOf(OneOfOperation.class);
    assertThat(this.factory.createForName(new OperationName("subset_of")))
        .isInstanceOf(SubsetOfOperation.class);
    assertThat(this.factory.createForName(new OperationName("superset_of")))
        .isInstanceOf(SupersetOfOperation.class);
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
  void canBeExtended() {
    final EssentialOperation essential = new EssentialOperation();
    final DefaultPolicyOperationFactory custom = new DefaultPolicyOperationFactory() {
      @Override
      public PolicyOperation createForName(final OperationName name) {
        return "essential".equals(name.getValue()) ? essential : super.createForName(name);
      }
    };
    assertThat(custom.createForName(new OperationName("essential"))).isSameAs(essential);
    assertThat(custom.createForName(new OperationName("value"))).isInstanceOf(ValueOperation.class);
  }

}
