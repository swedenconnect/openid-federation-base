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
package se.swedenconnect.oidf.base.trust.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.trust.event.FederationResolverListener;
import se.swedenconnect.oidf.base.trust.event.ResolveResponseRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustChainListener;
import se.swedenconnect.oidf.base.trust.event.TrustChainRejectedEvent;
import se.swedenconnect.oidf.base.trust.event.TrustMarkListener;
import se.swedenconnect.oidf.base.trust.event.TrustMarkRejectedEvent;

import java.util.Locale;
import java.util.Objects;

/**
 * Records Micrometer metrics from the events of trust chains, trust marks and federation resolvers.
 * <p>
 * The meters are counters:
 * </p>
 * <ul>
 * <li>{@value #TRUST_CHAIN_REJECTED}, trust chains that are not valid, tagged with {@code reason},</li>
 * <li>{@value #TRUST_MARK_REJECTED}, trust marks that are not accepted, tagged with {@code type}, the trust mark
 * type,</li>
 * <li>{@value #RESOLVE_RESPONSE_REJECTED}, resolve responses that are rejected, tagged with {@code resolver}.</li>
 * </ul>
 * <p>
 * The listener is registered on the {@link se.swedenconnect.oidf.base.event.FederationListeners} given to the trust
 * chain builder and validator, the trust mark collector and the resolver trust manager. The meters of the federation
 * client are recorded by {@link se.swedenconnect.oidf.base.metrics.FederationClientMetrics}, which is registered on
 * its own. Micrometer is an optional dependency, which an application that uses this class must add.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustMetrics implements TrustChainListener, TrustMarkListener, FederationResolverListener {

  /** The name of the counter of rejected trust chains. */
  public static final String TRUST_CHAIN_REJECTED = "oidf.trust-chain.rejected";

  /** The name of the counter of rejected trust marks. */
  public static final String TRUST_MARK_REJECTED = "oidf.trust-mark.rejected";

  /** The name of the counter of rejected resolve responses. */
  public static final String RESOLVE_RESPONSE_REJECTED = "oidf.resolve-response.rejected";

  /** The meter registry. */
  private final MeterRegistry registry;

  /**
   * Constructor.
   *
   * @param registry the meter registry
   */
  public TrustMetrics(final @NonNull MeterRegistry registry) {
    this.registry = Objects.requireNonNull(registry, "registry must not be null");
  }

  /** {@inheritDoc} */
  @Override
  public void onTrustChainRejected(final @NonNull TrustChainRejectedEvent event) {
    Counter.builder(TRUST_CHAIN_REJECTED)
        .description("Trust chains that are not valid")
        .tag("reason", event.getReason().name().toLowerCase(Locale.ROOT).replace('_', '-'))
        .register(this.registry)
        .increment();
  }

  /** {@inheritDoc} */
  @Override
  public void onTrustMarkRejected(final @NonNull TrustMarkRejectedEvent event) {
    Counter.builder(TRUST_MARK_REJECTED)
        .description("Trust marks that are not accepted")
        .tag("type", event.getTrustMarkType())
        .register(this.registry)
        .increment();
  }

  /** {@inheritDoc} */
  @Override
  public void onResolveResponseRejected(final @NonNull ResolveResponseRejectedEvent event) {
    Counter.builder(RESOLVE_RESPONSE_REJECTED)
        .description("Resolve responses that are rejected")
        .tag("resolver", event.getResolver().getValue())
        .register(this.registry)
        .increment();
  }
}
