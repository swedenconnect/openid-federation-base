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
package se.swedenconnect.oidf.base.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tags;
import io.micrometer.core.instrument.Timer;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.event.CacheStoreFullEvent;
import se.swedenconnect.oidf.base.event.CacheStoreListener;
import se.swedenconnect.oidf.base.event.FederationClientListener;
import se.swedenconnect.oidf.base.event.FederationServiceCallEvent;
import se.swedenconnect.oidf.base.event.StaleValueUsedEvent;

import java.util.Locale;
import java.util.Objects;

/**
 * Records Micrometer metrics from the events of the federation client and the cache stores.
 * <p>
 * The meters are:
 * </p>
 * <ul>
 * <li>{@value #CALLS}, a timer of the calls to federation services, tagged with {@code endpoint} and {@code outcome},
 * and with {@code entity} for the calls that the {@link EntityTagPolicy} tags,</li>
 * <li>{@value #STALE}, a counter of the cached values used after a failed fetch, tagged with {@code endpoint},</li>
 * <li>{@value #FULL}, a counter of the times an in-memory cache store became full.</li>
 * </ul>
 * <p>
 * The listener is registered on the {@link se.swedenconnect.oidf.base.event.FederationListeners} given to the
 * federation client. Micrometer is an optional dependency, which an application that uses this class must add.
 * </p>
 *
 * @author Martin Lindström
 */
public class FederationClientMetrics implements FederationClientListener, CacheStoreListener {

  /** The name of the timer of the calls to federation services. */
  public static final String CALLS = "oidf.federation.calls";

  /** The name of the counter of cached values used after a failed fetch. */
  public static final String STALE = "oidf.cache.stale";

  /** The name of the counter of the times a cache store became full. */
  public static final String FULL = "oidf.cache.full";

  /** The meter registry. */
  private final MeterRegistry registry;

  /** Decides which calls are tagged with the entity. */
  private final EntityTagPolicy entityTagPolicy;

  /**
   * Constructor.
   *
   * @param registry the meter registry
   * @param entityTagPolicy which calls are tagged with the entity, or {@code null} for
   *     {@link EntityTagPolicy#defaults()}
   */
  public FederationClientMetrics(final @NonNull MeterRegistry registry,
      final @Nullable EntityTagPolicy entityTagPolicy) {
    this.registry = Objects.requireNonNull(registry, "registry must not be null");
    this.entityTagPolicy = entityTagPolicy != null ? entityTagPolicy : EntityTagPolicy.defaults();
  }

  /** {@inheritDoc} */
  @Override
  public void onServiceCall(final @NonNull FederationServiceCallEvent event) {
    Tags tags = Tags.of("endpoint", tagValue(event.getEndpoint()), "outcome", tagValue(event.getOutcome()));
    final String entity = this.entityTagPolicy.tagOf(event.getEndpoint(), event.getEntityId());
    if (entity != null) {
      tags = tags.and("entity", entity);
    }
    Timer.builder(CALLS)
        .description("Calls to federation services")
        .tags(tags)
        .register(this.registry)
        .record(event.getDuration());
  }

  /** {@inheritDoc} */
  @Override
  public void onStaleValueUsed(final @NonNull StaleValueUsedEvent event) {
    Counter.builder(STALE)
        .description("Cached values used after a failed fetch")
        .tag("endpoint", tagValue(event.getEndpoint()))
        .register(this.registry)
        .increment();
  }

  /** {@inheritDoc} */
  @Override
  public void onStoreFull(final @NonNull CacheStoreFullEvent event) {
    Counter.builder(FULL)
        .description("Times a cache store became full and dropped entries that had not expired")
        .register(this.registry)
        .increment();
  }

  /**
   * Gives the tag value of an enum constant, in lower case with {@code -}.
   *
   * @param value the enum constant
   * @return the tag value
   */
  private static @NonNull String tagValue(final @NonNull Enum<?> value) {
    return value.name().toLowerCase(Locale.ROOT).replace('_', '-');
  }
}
