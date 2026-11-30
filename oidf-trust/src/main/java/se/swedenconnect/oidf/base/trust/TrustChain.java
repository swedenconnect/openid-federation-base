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
package se.swedenconnect.oidf.base.trust;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.EntityStatementJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * A trust chain (OpenID Federation 1.0, Section 4): the Entity Configuration of the subject, the Subordinate
 * Statements from the subject's immediate superior up to the Trust Anchor, and the Entity Configuration of the Trust
 * Anchor. When the subject is the Trust Anchor, the chain is the Trust Anchor's Entity Configuration only.
 * <p>
 * The constructor checks the structure: each statement is about the issuer of the statement before it, the first is
 * about the subject, and the last is issued by the Trust Anchor. Signatures, time claims and constraints are not
 * checked; a trust chain must be validated before its contents are used.
 * </p>
 *
 * @author Martin Lindström
 */
public final class TrustChain {

  /** The Entity Configuration of the subject. */
  private final EntityConfigurationJwt subjectConfiguration;

  /** The Subordinate Statements, from the subject's immediate superior up to the Trust Anchor. */
  private final List<SubordinateStatementJwt> subordinateStatements;

  /** The Entity Configuration of the Trust Anchor. */
  private final EntityConfigurationJwt trustAnchorConfiguration;

  /**
   * Constructor.
   *
   * @param subjectConfiguration the Entity Configuration of the subject
   * @param subordinateStatements the Subordinate Statements, the one about the subject first; empty if the subject
   *     is the Trust Anchor
   * @param trustAnchorConfiguration the Entity Configuration of the Trust Anchor
   * @throws IllegalArgumentException if the statements do not form a chain from the subject to the Trust Anchor
   */
  public TrustChain(final @NonNull EntityConfigurationJwt subjectConfiguration,
      final @NonNull List<SubordinateStatementJwt> subordinateStatements,
      final @NonNull EntityConfigurationJwt trustAnchorConfiguration) {
    this.subjectConfiguration = Objects.requireNonNull(subjectConfiguration, "subjectConfiguration must not be null");
    this.subordinateStatements =
        List.copyOf(Objects.requireNonNull(subordinateStatements, "subordinateStatements must not be null"));
    this.trustAnchorConfiguration =
        Objects.requireNonNull(trustAnchorConfiguration, "trustAnchorConfiguration must not be null");

    if (this.subordinateStatements.isEmpty()) {
      if (!subjectConfiguration.serialize().equals(trustAnchorConfiguration.serialize())) {
        throw new IllegalArgumentException(
            "A trust chain without Subordinate Statements must have the Trust Anchor as subject");
      }
      return;
    }
    EntityID expectedSubject = subjectConfiguration.getSubject();
    for (final SubordinateStatementJwt statement : this.subordinateStatements) {
      if (!expectedSubject.equals(statement.getSubject())) {
        throw new IllegalArgumentException("Subordinate Statement from %s is about %s, expected %s"
            .formatted(statement.getIssuer(), statement.getSubject(), expectedSubject));
      }
      expectedSubject = statement.getIssuer();
    }
    if (!expectedSubject.equals(trustAnchorConfiguration.getSubject())) {
      throw new IllegalArgumentException("The last Subordinate Statement is issued by %s, not by the Trust Anchor %s"
          .formatted(expectedSubject, trustAnchorConfiguration.getSubject()));
    }
  }

  /**
   * Creates a trust chain from its statements in the order of a {@code trust_chain} claim or header (OpenID Federation
   * 1.0, Section 4.3): the subject's Entity Configuration first, then the Subordinate Statements, and the Trust
   * Anchor's Entity Configuration last. When the subject is the Trust Anchor, the list holds its Entity Configuration
   * only.
   *
   * @param statements the statements
   * @return the trust chain
   * @throws IllegalArgumentException if the statements do not form a trust chain
   */
  public static @NonNull TrustChain of(final @NonNull List<EntityStatementJwt> statements) {
    Objects.requireNonNull(statements, "statements must not be null");
    if (statements.isEmpty()) {
      throw new IllegalArgumentException("A trust chain must have at least one statement");
    }
    if (!(statements.getFirst() instanceof final EntityConfigurationJwt subject)
        || !(statements.getLast() instanceof final EntityConfigurationJwt trustAnchor)) {
      throw new IllegalArgumentException("A trust chain must start and end with an Entity Configuration");
    }
    if (statements.size() == 1) {
      return new TrustChain(subject, List.of(), subject);
    }
    final List<SubordinateStatementJwt> subordinateStatements = new ArrayList<>();
    for (final EntityStatementJwt statement : statements.subList(1, statements.size() - 1)) {
      if (!(statement instanceof final SubordinateStatementJwt subordinateStatement)) {
        throw new IllegalArgumentException("A trust chain has only Subordinate Statements between its ends");
      }
      subordinateStatements.add(subordinateStatement);
    }
    return new TrustChain(subject, subordinateStatements, trustAnchor);
  }

  /**
   * Gets the subject of the trust chain.
   *
   * @return the entity identifier of the subject
   */
  public @NonNull EntityID getSubject() {
    return this.subjectConfiguration.getSubject();
  }

  /**
   * Gets the Trust Anchor of the trust chain.
   *
   * @return the entity identifier of the Trust Anchor
   */
  public @NonNull EntityID getTrustAnchor() {
    return this.trustAnchorConfiguration.getSubject();
  }

  /**
   * Gets the Entity Configuration of the subject.
   *
   * @return the Entity Configuration
   */
  public @NonNull EntityConfigurationJwt getSubjectConfiguration() {
    return this.subjectConfiguration;
  }

  /**
   * Gets the Subordinate Statements, the one about the subject first and the one issued by the Trust Anchor last.
   *
   * @return the Subordinate Statements, empty if the subject is the Trust Anchor
   */
  public @NonNull List<SubordinateStatementJwt> getSubordinateStatements() {
    return this.subordinateStatements;
  }

  /**
   * Gets the Entity Configuration of the Trust Anchor.
   *
   * @return the Entity Configuration
   */
  public @NonNull EntityConfigurationJwt getTrustAnchorConfiguration() {
    return this.trustAnchorConfiguration;
  }

  /**
   * Gets the Intermediates of the chain, from the subject's immediate superior upward.
   *
   * @return the entity identifiers of the Intermediates, empty if there are none
   */
  public @NonNull List<EntityID> getIntermediates() {
    final List<EntityID> intermediates = new ArrayList<>();
    for (int i = 0; i < this.subordinateStatements.size() - 1; i++) {
      intermediates.add(this.subordinateStatements.get(i).getIssuer());
    }
    return Collections.unmodifiableList(intermediates);
  }

  /**
   * Gets all statements of the chain, the subject's Entity Configuration first and the Trust Anchor's Entity
   * Configuration last. When the subject is the Trust Anchor, the list holds its Entity Configuration once.
   *
   * @return the statements
   */
  public @NonNull List<EntityStatementJwt> getStatements() {
    final List<EntityStatementJwt> statements = new ArrayList<>();
    statements.add(this.subjectConfiguration);
    if (!this.subordinateStatements.isEmpty()) {
      statements.addAll(this.subordinateStatements);
      statements.add(this.trustAnchorConfiguration);
    }
    return Collections.unmodifiableList(statements);
  }

  /**
   * Gets the number of statements of the chain, as given by {@link #getStatements()}.
   *
   * @return the length of the chain
   */
  public int getLength() {
    return this.subordinateStatements.isEmpty() ? 1 : this.subordinateStatements.size() + 2;
  }

  /**
   * Gets the expiration time of the chain: the earliest {@code exp} of its statements (OpenID Federation 1.0,
   * Section 10.4).
   *
   * @return the expiration time
   */
  public @NonNull Instant getExpirationTime() {
    return this.getStatements().stream()
        .map(EntityStatementJwt::getExpirationTime)
        .min(Instant::compareTo)
        .orElseThrow();
  }

  /**
   * Gives the entities of the chain, from the subject to the Trust Anchor, for logging.
   */
  @Override
  public @NonNull String toString() {
    final List<EntityID> entities = new ArrayList<>();
    entities.add(this.getSubject());
    if (!this.subordinateStatements.isEmpty()) {
      entities.addAll(this.getIntermediates());
      entities.add(this.getTrustAnchor());
    }
    return "TrustChain" + entities;
  }

}
