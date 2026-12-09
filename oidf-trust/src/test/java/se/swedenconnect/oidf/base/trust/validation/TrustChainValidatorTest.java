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

import com.nimbusds.jose.jwk.ECKey;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.trust.EntityTrust;
import se.swedenconnect.oidf.base.trust.TestFederation;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.oidf.base.trust.TrustErrorCodes;
import se.swedenconnect.oidf.base.trust.TrustedEntity;

import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.id;

/**
 * Test cases for {@link TrustChainValidator} and its steps.
 *
 * @author Martin Lindström
 */
class TrustChainValidatorTest {

  private static final String TA = "https://ta.example.com";

  private static final String IM = "https://im.example.com";

  private static final String LEAF = "https://rp.example.com";

  private final TestFederation federation = new TestFederation().subordinate(TA, IM).subordinate(IM, LEAF);

  private final TrustChainValidator validator = new TrustChainValidator(CLOCK);

  @Test
  void validChain() throws Exception {
    final EntityTrust trust = this.trust();
    assertThatNoException().isThrownBy(() -> this.validator.validate(this.chain(), trust));
    final EntityConfigurationJwt ta = this.ec(TA);
    assertThatNoException().isThrownBy(() -> this.validator.validate(new TrustChain(ta, List.of(), ta), trust));
  }

  @Test
  void trustedKeyGivenAsPublicKey() throws Exception {
    final ECKey key = (ECKey) this.federation.trusted(TA).getKeys().getKeys().getFirst();
    final EntityTrust trust = EntityTrust.of("test",
        TrustedEntity.builder(id(TA)).publicKey(key.getKeyID(), key.toECPublicKey()).build());
    assertThatNoException().isThrownBy(() -> this.validator.validate(this.chain(), trust));
  }

  @Test
  void notTrusted() {
    final EntityTrust other = EntityTrust.of("other", this.federation.trusted(IM));
    assertThatThrownBy(() -> this.validator.validate(this.chain(), other))
        .isInstanceOf(TrustChainValidationException.class)
        .hasMessageContaining("'other'").hasMessageContaining(TA + " is not trusted");
  }

  @Test
  void wrongTrustAnchorKeys() throws Exception {
    final EntityTrust trust = this.trust();
    final TrustChain chain = this.chain();
    this.federation.newKeys(TA);
    assertThatThrownBy(() -> this.validator.validate(chain, EntityTrust.of("test", this.federation.trusted(TA))))
        .isInstanceOf(TrustChainValidationException.class).hasMessageContaining("configured keys");
    assertThatNoException().isThrownBy(() -> this.validator.validate(chain, trust));
  }

  @Test
  void trustAnchorMustPublishItsSigningKey() throws Exception {
    final EntityTrust trust = this.trust();
    final Map<String, Object> claims = new LinkedHashMap<>(this.ec(TA).getClaimsSet().toJSONObject());
    final TestFederation other = new TestFederation().subordinate(TA, IM);
    claims.put("jwks", other.trusted(TA).getKeys().toJSONObject());
    final EntityConfigurationJwt ta = EntityConfigurationJwt.parse(this.federation.sign(TA, claims));
    final TrustChain chain = new TrustChain(this.ec(LEAF),
        List.of(this.federation.fetch(id(IM), id(LEAF)), this.federation.fetch(id(TA), id(IM))), ta);
    assertThatThrownBy(() -> this.validator.validate(chain, trust))
        .isInstanceOf(TrustChainValidationException.class)
        .hasMessageContaining("Entity Configuration of " + TA).hasMessageContaining("its own jwks");
  }

  @Test
  void brokenSignature() throws Exception {
    final EntityConfigurationJwt leaf = this.ec(LEAF);
    this.federation.newKeys(LEAF);
    final TrustChain chain = new TrustChain(leaf, List.of(this.federation.fetch(id(IM), id(LEAF)),
        this.federation.fetch(id(TA), id(IM))), this.ec(TA));
    assertThatThrownBy(() -> this.validator.validate(chain, this.trust()))
        .isInstanceOf(TrustChainValidationException.class)
        .hasMessageContaining("Entity Configuration of " + LEAF)
        .hasMessageContaining("the jwks of the statement about its issuer");
  }

  @Test
  void expiredStatement() {
    this.federation.expired(TA, IM);
    assertThatThrownBy(() -> this.validator.validate(this.chain(), this.trust()))
        .isInstanceOf(TrustChainValidationException.class)
        .hasMessageContaining("Subordinate Statement from %s about %s".formatted(TA, IM))
        .hasMessageContaining("expired");
  }

  @Test
  void issuedInTheFuture() {
    final TrustChainValidator early = new TrustChainValidator(
        ClockSettings.defaults().withClock(Clock.fixed(TestFederation.NOW.minus(Duration.ofHours(1)), ZoneOffset.UTC)));
    assertThatThrownBy(() -> early.validate(this.chain(), this.trust()))
        .isInstanceOf(TrustChainValidationException.class).hasMessageContaining("issued in the future");
  }

  @Test
  void brokenConstraints() throws Exception {
    final TestFederation constrained = new TestFederation()
        .subordinate(TA, IM, new TrustChainConstraints(0, null, null, null)).subordinate(IM, LEAF);
    final TrustChain chain = new TrustChain(constrained.entityConfiguration(id(LEAF), null),
        List.of(constrained.fetch(id(IM), id(LEAF)), constrained.fetch(id(TA), id(IM))),
        constrained.entityConfiguration(id(TA), null));
    final EntityTrust trust = EntityTrust.of("test", constrained.trusted(TA));
    assertThatNoException().isThrownBy(() -> this.validator.validate(chain, trust));

    final List<TrustChainValidationStep> steps = new ArrayList<>(TrustChainValidator.defaultSteps());
    steps.add(new ConstraintsValidationStep());
    assertThatThrownBy(() -> new TrustChainValidator(steps, CLOCK).validate(chain, trust))
        .isInstanceOf(TrustChainValidationException.class).hasMessageContaining("max_path_length");
  }

  @Test
  void criticalClaims() throws Exception {
    this.federation.criticalClaim(LEAF, "https://example.com/claim");
    final TrustChain chain = this.chain();
    assertThatThrownBy(() -> this.validator.validate(chain, this.trust()))
        .isInstanceOf(TrustChainValidationException.class)
        .hasMessageContaining("crit lists https://example.com/claim, which is not understood");

    final List<TrustChainValidationStep> steps = new ArrayList<>(TrustChainValidator.defaultSteps());
    steps.add(new TrustChainValidationStep() {
      @Override
      public void validate(final @NonNull TrustChain c, final @NonNull TrustChainValidationContext context) {
      }

      @Override
      public @NonNull Set<String> understoodClaims() {
        return Set.of("https://example.com/claim");
      }
    });
    assertThatNoException().isThrownBy(() -> new TrustChainValidator(steps, CLOCK).validate(chain, this.trust()));
  }

  @Test
  void ecLocationMayBeCritical() throws Exception {
    final TestFederation hosting = new TestFederation().subordinate(TA, IM).hosted(IM, LEAF, false);
    final SubordinateStatementJwt aboutLeaf = hosting.fetch(id(IM), id(LEAF));
    final Map<String, Object> claims = new LinkedHashMap<>(aboutLeaf.getClaimsSet().toJSONObject());
    claims.put("crit", List.of("ec_location"));
    final TrustChain chain = new TrustChain(hosting.entityConfiguration(id(LEAF), "https://im.example.com/x"),
        List.of(SubordinateStatementJwt.parse(hosting.sign(IM, claims)), hosting.fetch(id(TA), id(IM))),
        hosting.entityConfiguration(id(TA), null));
    assertThatNoException().isThrownBy(
        () -> this.validator.validate(chain, EntityTrust.of("test", hosting.trusted(TA))));
  }

  @Test
  void statementSyntax() throws Exception {
    this.assertInvalidLeaf(Map.of("crit", List.of()), "crit must not be empty");
    this.assertInvalidLeaf(Map.of("crit", List.of("x", "x"), "x", 1), "twice");
    this.assertInvalidLeaf(Map.of("crit", List.of("metadata")), "defined by the specification");
    this.assertInvalidLeaf(Map.of("crit", List.of("x")), "not a claim of the statement");
    this.assertInvalidLeaf(Map.of("trust_anchor_hints", List.of()), "trust_anchor_hints must not be empty");
  }

  @Test
  void customStepRunsAfterDefaultSteps() {
    final List<TrustChainValidationStep> steps = new ArrayList<>(TrustChainValidator.defaultSteps());
    steps.add((chain, context) -> {
      throw new TrustChainValidationException(TrustErrorCodes.INVALID_TRUST_CHAIN,
          "rejected by profile in " + context.getEntityTrust().getName());
    });
    final TrustChainValidator profile = new TrustChainValidator(steps, CLOCK);
    assertThatThrownBy(() -> profile.validate(this.chain(), this.trust()))
        .hasMessageContaining("rejected by profile in test");

    this.federation.expired(TA, IM);
    assertThatThrownBy(() -> profile.validate(this.chain(), this.trust())).hasMessageContaining("expired");
  }

  @Test
  void entityTrust() {
    final TrustedEntity ta = this.federation.trusted(TA);
    final EntityTrust trust = EntityTrust.of("test", ta);
    assertThat(trust.getName()).isEqualTo("test");
    assertThat(trust.getTrustedEntity(id(TA))).isEqualTo(ta);
    assertThat(trust.getTrustedEntity(id(IM))).isNull();
    assertThat(trust.toString()).contains("test", TA);
    assertThatThrownBy(() -> EntityTrust.of(" ", ta)).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> EntityTrust.of("test")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> EntityTrust.of("test", ta, ta)).isInstanceOf(IllegalArgumentException.class);
  }

  private void assertInvalidLeaf(final Map<String, Object> changes, final String message) throws Exception {
    final Map<String, Object> claims = new LinkedHashMap<>(this.ec(LEAF).getClaimsSet().toJSONObject());
    claims.putAll(changes);
    final TrustChain chain = new TrustChain(EntityConfigurationJwt.parse(this.federation.sign(LEAF, claims)),
        List.of(this.federation.fetch(id(IM), id(LEAF)), this.federation.fetch(id(TA), id(IM))), this.ec(TA));
    assertThatThrownBy(() -> this.validator.validate(chain, this.trust()))
        .isInstanceOf(TrustChainValidationException.class).hasMessageContaining(message);
  }

  private TrustChain chain() throws Exception {
    return new TrustChain(this.ec(LEAF),
        List.of(this.federation.fetch(id(IM), id(LEAF)), this.federation.fetch(id(TA), id(IM))), this.ec(TA));
  }

  private EntityConfigurationJwt ec(final String entity) throws Exception {
    return this.federation.entityConfiguration(id(entity), null);
  }

  private EntityTrust trust() {
    return EntityTrust.of("test", this.federation.trusted(TA));
  }

}
