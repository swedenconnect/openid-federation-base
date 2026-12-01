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
package se.swedenconnect.oidf.base.trust.registry;

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.trust.resolution.ResolvedMetadata;

import java.util.Objects;
import java.util.Set;

/**
 * The effective metadata and the locally assigned trust mark types of a federation peer, as given to and returned by a
 * {@link PeerPlugin}.
 *
 * @param metadata the effective metadata
 * @param trustMarkTypes the trust mark types assigned locally
 * @author Martin Lindström
 */
public record PeerChanges(@NonNull ResolvedMetadata metadata, @NonNull Set<String> trustMarkTypes) {

  /**
   * Constructor.
   *
   * @param metadata the effective metadata
   * @param trustMarkTypes the trust mark types assigned locally
   */
  public PeerChanges {
    Objects.requireNonNull(metadata, "metadata must not be null");
    trustMarkTypes = Set.copyOf(Objects.requireNonNull(trustMarkTypes, "trustMarkTypes must not be null"));
  }

}
