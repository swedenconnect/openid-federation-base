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
package se.swedenconnect.oidf.base.spring.autoconfigure.core;

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.spring.client.RestClientFederationClient;

/**
 * Adjusts the builder of the federation client that the starter creates, for what the settings under
 * {@code oidf.client} cannot express. The starter calls every bean of this type, in their order, after it has applied
 * the settings and before the client is built.
 * <p>
 * For example, an application that wants the host as {@code client.name} of {@code http.client.requests} gives
 * Spring's own observation convention:
 * </p>
 * <pre>
 * &#64;Bean
 * FederationClientCustomizer hostAsClientName() {
 *   return builder -&gt; builder.observationConvention(new DefaultClientRequestObservationConvention());
 * }
 * </pre>
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface FederationClientCustomizer {

  /**
   * Adjusts the builder of the federation client.
   *
   * @param builder the builder, with the settings applied
   */
  void customize(final RestClientFederationClient.@NonNull Builder builder);

}
