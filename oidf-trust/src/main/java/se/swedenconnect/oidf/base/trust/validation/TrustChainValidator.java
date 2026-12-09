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
package se.swedenconnect.oidf.base.trust.validation;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.builder.SubordinateStatementBuilder;
import se.swedenconnect.oidf.base.event.FederationListeners;
import se.swedenconnect.oidf.base.nimbus.federation.SubordinateStatementClaimsSet;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;
import se.swedenconnect.oidf.base.trust.TrustedEntity;
import se.swedenconnect.oidf.base.trust.event.TrustChainListener;
import se.swedenconnect.oidf.base.trust.event.TrustChainRejectedEvent;

import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Validates trust chains (OpenID Federation 1.0, Section 10.2) against an {@link EntityTrust}. The chain must end at
 * one of the trusted entities, whose configured keys verify its last Entity Configuration. The validator holds no
 * trust of its own, so one validator serves several contexts.
 * <p>
 * The steps run in order, and the first problem ends the validation with a {@link TrustChainValidationException}.
 * The default steps, from {@link #defaultSteps()}, are cheap checks first and signatures last:
 * </p>
 * <ol>
 * <li>{@link StatementSyntaxValidationStep}: the rules for claims that parsing does not check,</li>
 * <li>{@link CriticalClaimsValidationStep}: claims listed in {@code crit} must be understood,</li>
 * <li>{@link SignatureValidationStep}: time claims and signatures.</li>
 * </ol>
 * <p>
 * The {@code constraints} of the Subordinate Statements are applied when the chain is resolved (OpenID Federation
 * 1.0, Section 6.2), not by the default steps. {@link ConstraintsValidationStep} checks them, for a caller that
 * validates a chain without resolving it.
 * </p>
 * <p>
 * A federation profile adds steps of its own with {@link #TrustChainValidator(List, ClockSettings)}, typically after
 * the default steps. A claim that a step processes may be listed in {@code crit} when the step declares it in
 * {@link TrustChainValidationStep#understoodClaims()}.
 * </p>
 *
 * @author Martin Lindström
 */
public class TrustChainValidator {

  /** Class logger. */
  private static final Logger log = LoggerFactory.getLogger(TrustChainValidator.class);

  /** The extension claims that the library processes. */
  private static final Set<String> LIBRARY_CLAIMS = Set.of(SubordinateStatementBuilder.EC_LOCATION_CLAIM_NAME,
      SubordinateStatementClaimsSet.REGISTRATION_POLICY_CLAIM_NAME);

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** The steps. */
  private final List<TrustChainValidationStep> steps;

  /** The claims that may be listed in {@code crit}. */
  private final Set<String> understoodClaims;

  /** The listeners. */
  private final FederationListeners listeners;

  /**
   * Constructor for a validator with the default steps.
   *
   * @param clockSettings the clock and clock skew for the time checks, or {@code null} for
   *     {@link ClockSettings#defaults()}
   */
  public TrustChainValidator(final @Nullable ClockSettings clockSettings) {
    this(defaultSteps(), clockSettings);
  }

  /**
   * Constructor for a validator with the given steps, run in the given order.
   *
   * @param steps the steps
   * @param clockSettings the clock and clock skew for the time checks, or {@code null} for
   *     {@link ClockSettings#defaults()}
   */
  public TrustChainValidator(final @NonNull List<TrustChainValidationStep> steps,
      final @Nullable ClockSettings clockSettings) {
    this(steps, null, clockSettings);
  }

  /**
   * Constructor for a validator with the given steps, run in the given order, that tells the
   * {@link TrustChainListener}s about rejected chains.
   *
   * @param steps the steps
   * @param listeners the listeners, or {@code null} for none
   * @param clockSettings the clock and clock skew for the time checks, or {@code null} for
   *     {@link ClockSettings#defaults()}
   */
  public TrustChainValidator(final @NonNull List<TrustChainValidationStep> steps,
      final @Nullable FederationListeners listeners, final @Nullable ClockSettings clockSettings) {
    this.listeners = listeners != null ? listeners : new FederationListeners();
    this.steps = List.copyOf(Objects.requireNonNull(steps, "steps must not be null"));
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    final Set<String> understood = new HashSet<>(LIBRARY_CLAIMS);
    this.steps.forEach(step -> understood.addAll(step.understoodClaims()));
    this.understoodClaims = Set.copyOf(understood);
  }

  /**
   * Gets new instances of the default steps, in their order.
   *
   * @return the default steps
   */
  public static @NonNull List<TrustChainValidationStep> defaultSteps() {
    return List.of(new StatementSyntaxValidationStep(), new CriticalClaimsValidationStep(),
        new SignatureValidationStep());
  }

  /**
   * Validates a trust chain.
   *
   * @param chain the trust chain
   * @param entityTrust the trusted entities of the context to validate in
   * @throws TrustChainValidationException if the chain is not valid, or does not end at a trusted entity
   */
  public void validate(final @NonNull TrustChain chain, final @NonNull EntityTrust entityTrust)
      throws TrustChainValidationException {
    Objects.requireNonNull(chain, "chain must not be null");
    Objects.requireNonNull(entityTrust, "entityTrust must not be null");
    final TrustedEntity trustedEntity = entityTrust.getTrustedEntity(chain.getTrustAnchor());
    if (trustedEntity == null) {
      throw this.rejected(chain, entityTrust, TrustChainRejectedEvent.Reason.UNTRUSTED_TRUST_ANCHOR,
          new TrustChainValidationException(TrustErrorCodes.INVALID_TRUST_CHAIN,
          "%s is not trusted".formatted(chain.getTrustAnchor())));
    }
    final TrustChainValidationContext context =
        new TrustChainValidationContext(entityTrust, trustedEntity, this.understoodClaims, this.clockSettings);
    for (final TrustChainValidationStep step : this.steps) {
      try {
        step.validate(chain, context);
        log.trace("{} passed the validation step {} in '{}'", chain, step.getClass().getSimpleName(),
            entityTrust.getName());
      }
      catch (final TrustChainValidationException e) {
        throw this.rejected(chain, entityTrust, e instanceof SignatureValidationStep.StatementTimeException
            ? TrustChainRejectedEvent.Reason.TIME
            : reasonOf(step), e);
      }
    }
    log.debug("{} is valid in '{}'", chain, entityTrust.getName());
  }

  /**
   * Creates the exception for a rejected chain, naming the chain and the context.
   *
   * @param chain the chain
   * @param entityTrust the context
   * @param reason the reason, for the event
   * @param cause the problem
   * @return the exception
   */
  private @NonNull TrustChainValidationException rejected(final @NonNull TrustChain chain,
      final @NonNull EntityTrust entityTrust, final TrustChainRejectedEvent.@NonNull Reason reason,
      final @NonNull TrustChainValidationException cause) {
    final String message = "%s is not valid in '%s': %s".formatted(chain, entityTrust.getName(), cause.getMessage());
    log.info("{} (reason {})", message, reason);
    this.listeners.publish(TrustChainListener.class,
        () -> new TrustChainRejectedEvent(this.clockSettings.now(), chain.getSubject(), chain.getTrustAnchor(),
            entityTrust.getName(), reason, Objects.requireNonNull(cause.getMessage())),
        TrustChainListener::onTrustChainRejected);
    return new TrustChainValidationException(cause.getErrorCode(), message, cause);
  }

  /**
   * Gives the reason for a rejection from the step that failed.
   *
   * @param step the step
   * @return the reason
   */
  private static TrustChainRejectedEvent.@NonNull Reason reasonOf(final @NonNull TrustChainValidationStep step) {
    return switch (step) {
      case final StatementSyntaxValidationStep ignored -> TrustChainRejectedEvent.Reason.SYNTAX;
      case final SignatureValidationStep ignored -> TrustChainRejectedEvent.Reason.SIGNATURE;
      case final CriticalClaimsValidationStep ignored -> TrustChainRejectedEvent.Reason.CRITICAL_CLAIM;
      case final ConstraintsValidationStep ignored -> TrustChainRejectedEvent.Reason.CONSTRAINTS;
      default -> TrustChainRejectedEvent.Reason.OTHER;
    };
  }

}
