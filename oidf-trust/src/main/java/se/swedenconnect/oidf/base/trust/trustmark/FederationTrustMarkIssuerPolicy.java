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
package se.swedenconnect.oidf.base.trust.trustmark;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * A {@link TrustMarkIssuerPolicy} that accepts the issuers that the subject's federation trusts: those listed for the
 * trust mark type in the {@code trust_mark_issuers} claim of the Trust Anchor of the subject's trust chain, or any
 * issuer if the list for the type is empty (OpenID Federation 1.0, Section 3.1.2). A trust mark issued by that Trust
 * Anchor itself is also accepted. A type that is not listed has no accepted issuers.
 * <p>
 * Issuers that the application accepts on its own can be added per trust mark type.
 * </p>
 *
 * @author Martin Lindström
 */
public class FederationTrustMarkIssuerPolicy implements TrustMarkIssuerPolicy {

  /** Issuers accepted by the application, per trust mark type. */
  private final Map<String, Set<EntityID>> additionalIssuers;

  /**
   * Constructor for a policy that accepts the issuers trusted by the federation only.
   */
  public FederationTrustMarkIssuerPolicy() {
    this(Map.of());
  }

  /**
   * Constructor for a policy that also accepts issuers given by the application.
   *
   * @param additionalIssuers issuers accepted by the application, per trust mark type
   */
  public FederationTrustMarkIssuerPolicy(final @NonNull Map<String, ? extends Collection<EntityID>> additionalIssuers) {
    final Map<String, Set<EntityID>> issuers = new HashMap<>();
    Objects.requireNonNull(additionalIssuers, "additionalIssuers must not be null")
        .forEach((type, entities) -> issuers.put(type, Set.copyOf(entities)));
    this.additionalIssuers = Map.copyOf(issuers);
  }

  /** {@inheritDoc} */
  @Override
  public boolean isAccepted(final @NonNull TrustMarkJwt trustMark,
      final @NonNull EntityConfigurationJwt subjectTrustAnchor,
      final @NonNull EntityConfigurationJwt issuerTrustAnchor) {
    final EntityID issuer = trustMark.getIssuer();
    final String type = trustMark.getTrustMarkType();
    if (this.additionalIssuers.getOrDefault(type, Set.of()).contains(issuer)
        || issuer.equals(subjectTrustAnchor.getSubject())) {
      return true;
    }
    final Map<String, List<EntityID>> issuers = subjectTrustAnchor.getClaimsSet().getTrustMarkIssuers();
    if (issuers == null || !issuers.containsKey(type)) {
      return false;
    }
    final List<EntityID> listed = issuers.get(type);
    return listed.isEmpty() || listed.contains(issuer);
  }

}
