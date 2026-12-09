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
package se.swedenconnect.oidf.base.model;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ErrorCodes;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.nimbus.federation.ResolveClaimsSet;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A resolve response (OpenID Federation 1.0, Section 8.3.2): the resolved metadata and trust marks of an entity, with
 * the trust chain they were derived from.
 * <p>
 * Used instead of the Nimbus SDK's {@link com.nimbusds.openid.connect.sdk.federation.api.ResolveStatement}, which is
 * final and follows an earlier draft of the specification.
 * </p>
 *
 * @author Martin Lindström
 */
public class ResolveResponseJwt extends AbstractFederationJwt {

  /** The {@code typ} of a resolve response. */
  public static final JOSEObjectType TYPE = new JOSEObjectType("resolve-response+jwt");

  /** The claims. */
  private final ResolveClaimsSet claimsSet;

  /**
   * Constructor.
   *
   * @param jwt the signed JWT
   * @throws FederationValidationException if the JWT is not a valid resolve response
   */
  public ResolveResponseJwt(final @NonNull SignedJWT jwt) throws FederationValidationException {
    super(jwt, TYPE);
    this.claimsSet = this.parseClaimsSet(ResolveClaimsSet::new);
    checkEntityId(this.getSubject(), "sub");
    this.parseTrustChain();
    parseTrustMarks(this.claimsSet.getTrustMarkEntries());
    this.parseHeaderTrustChain();
  }

  /**
   * Parses a resolve response.
   *
   * @param jwt the compact JWT
   * @return the resolve response
   * @throws FederationValidationException if the JWT is not a valid resolve response
   */
  public static @NonNull ResolveResponseJwt parse(final @NonNull String jwt) throws FederationValidationException {
    return new ResolveResponseJwt(parseSignedJwt(jwt));
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull ResolveClaimsSet claims() {
    return this.claimsSet;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull ResolveClaimsSet getClaimsSet() {
    return this.copyClaimsSet(ResolveClaimsSet::new);
  }

  /**
   * Gets the {@code sub} claim, the resolved entity.
   *
   * @return the subject
   */
  public @NonNull EntityID getSubject() {
    return this.claimsSet.getSubjectEntityID();
  }

  /**
   * Gets the {@code exp} claim, which is required in a resolve response.
   */
  @Override
  public @NonNull Instant getExpirationTime() {
    return Objects.requireNonNull(super.getExpirationTime());
  }

  /**
   * Gets the resolved metadata for one Entity Type.
   *
   * @param entityType the Entity Type Identifier, for example {@code openid_provider}
   * @return the metadata, or {@code null}
   */
  public @Nullable Map<String, Object> getMetadata(final @NonNull String entityType) {
    return this.claimsSet.getMetadata().get(entityType);
  }

  /**
   * Gets the statements of the {@code trust_chain} claim, from the subject to the Trust Anchor, parsed from the
   * claims set. They were checked when the response was parsed, but are not verified.
   *
   * @return the trust chain, subject first
   */
  public @NonNull List<EntityStatementJwt> getTrustChain() {
    return parseValidated(this::parseTrustChain);
  }

  /**
   * Gets the trust marks of the {@code trust_marks} claim, parsed from the claims set. They were checked when the
   * response was parsed, but are not verified.
   *
   * @return the trust marks, or {@code null}
   */
  public @Nullable List<TrustMarkJwt> getTrustMarks() {
    return parseValidated(() -> parseTrustMarks(this.claimsSet.getTrustMarkEntries()));
  }

  /**
   * Gets the statements of the {@code trust_chain} header parameter: the trust chain from the issuer of the response
   * (the resolver) to the Trust Anchor (OpenID Federation 1.0, Section 4.3), parsed from the header. They were checked
   * when the response was parsed, but are not verified.
   *
   * @return the trust chain, issuer first, or {@code null} if the header is absent
   */
  public @Nullable List<EntityStatementJwt> getHeaderTrustChain() {
    return parseValidated(this::parseHeaderTrustChain);
  }

  /**
   * Parses the statements of the {@code trust_chain} claim.
   *
   * @return the trust chain
   * @throws FederationValidationException if a statement is not valid
   */
  private @NonNull List<EntityStatementJwt> parseTrustChain() throws FederationValidationException {
    return parseChain(this.claimsSet.getTrustChainStatements(), "trust_chain");
  }

  /**
   * Parses the statements of the {@code trust_chain} header parameter.
   *
   * @return the trust chain, or {@code null} if the header is absent
   * @throws FederationValidationException if the header or a statement is not valid
   */
  private @Nullable List<EntityStatementJwt> parseHeaderTrustChain() throws FederationValidationException {
    final Object header = this.getSignedJWT().getHeader().getCustomParam("trust_chain");
    if (header == null) {
      return null;
    }
    if (!(header instanceof final List<?> list) || list.isEmpty()
        || !list.stream().allMatch(String.class::isInstance)) {
      throw new FederationValidationException(ErrorCodes.INVALID_JWT,
          "The trust_chain header must be a non-empty array of strings");
    }
    return parseChain(list.stream().map(String.class::cast).toList(), "trust_chain header");
  }

  /**
   * Parses the statements of a trust chain.
   *
   * @param chain the compact statements
   * @param name where the chain comes from, for the error message
   * @return the statements
   * @throws FederationValidationException if a statement is not valid
   */
  private static @NonNull List<EntityStatementJwt> parseChain(final @NonNull List<String> chain,
      final @NonNull String name) throws FederationValidationException {
    final List<EntityStatementJwt> result = new ArrayList<>();
    for (final String statement : chain) {
      try {
        result.add(EntityStatementJwt.parse(statement));
      }
      catch (final FederationValidationException e) {
        throw new FederationValidationException(e.getErrorCode(),
            "Invalid statement in %s: %s".formatted(name, e.getMessage()), e);
      }
    }
    return Collections.unmodifiableList(result);
  }

  /**
   * Gets the {@code iat} claim, which is required in this statement type.
   *
   * @return the issue time
   */
  @Override
  public @NonNull Instant getIssueTime() {
    return Objects.requireNonNull(super.getIssueTime(), "iat is validated when parsed");
  }

}
