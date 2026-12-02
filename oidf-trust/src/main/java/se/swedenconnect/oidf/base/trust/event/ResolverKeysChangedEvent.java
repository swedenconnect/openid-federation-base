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
package se.swedenconnect.oidf.base.trust.event;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.event.FederationEvent;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * Published by the resolver trust manager when it stores keys for a federation resolver that differ from the ones it
 * held: at the first load, and after a key rollover. The key identifiers before are empty at the first load.
 *
 * @author Martin Lindström
 */
public class ResolverKeysChangedEvent extends FederationEvent {

  /** The name of the event type. */
  public static final String NAME = "federation_resolver_keys_changed";

  /** How the keys of a resolver were obtained. */
  public enum Source {

    /** From the Entity Configuration of the resolver, checked with configured or trusted keys. */
    ENTITY_CONFIGURATION,

    /** From the trust chain in the header of a resolve response. */
    HEADER_CHAIN,

    /** From a trust chain built to the resolver. */
    TRUST_CHAIN
  }

  /** The resolver. */
  private final EntityID resolver;

  /** How the keys were obtained. */
  private final Source source;

  /** The key identifiers before, empty at the first load. */
  private final Set<String> previousKeyIds;

  /** The key identifiers now. */
  private final Set<String> keyIds;

  /**
   * Constructor.
   *
   * @param time when the keys were stored
   * @param resolver the resolver
   * @param source how the keys were obtained
   * @param previousKeyIds the key identifiers before, empty at the first load
   * @param keyIds the key identifiers now
   */
  public ResolverKeysChangedEvent(final @NonNull Instant time, final @NonNull EntityID resolver,
      final @NonNull Source source, final @NonNull Set<String> previousKeyIds, final @NonNull Set<String> keyIds) {
    super(time);
    this.resolver = Objects.requireNonNull(resolver, "resolver must not be null");
    this.source = Objects.requireNonNull(source, "source must not be null");
    this.previousKeyIds = Set.copyOf(Objects.requireNonNull(previousKeyIds, "previousKeyIds must not be null"));
    this.keyIds = Set.copyOf(Objects.requireNonNull(keyIds, "keyIds must not be null"));
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String getName() {
    return NAME;
  }

  /**
   * Gets the resolver.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getResolver() {
    return this.resolver;
  }

  /**
   * Gets how the keys were obtained.
   *
   * @return the source
   */
  public @NonNull Source getSource() {
    return this.source;
  }

  /**
   * Gets the key identifiers before.
   *
   * @return the key identifiers, empty at the first load
   */
  public @NonNull Set<String> getPreviousKeyIds() {
    return this.previousKeyIds;
  }

  /**
   * Gets the key identifiers now.
   *
   * @return the key identifiers
   */
  public @NonNull Set<String> getKeyIds() {
    return this.keyIds;
  }

}
