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

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

/**
 * Decides whether the issuer of a trust mark is accepted. OpenID Federation 1.0 lets a Trust Anchor tell which issuers
 * the federation trusts for each trust mark type ({@code trust_mark_issuers}), but which issuers an application
 * accepts is its own decision. The policy is asked after trust in the issuer has been established with a trust
 * chain, and before the trust mark itself is checked.
 *
 * @author Martin Lindström
 * @see FederationTrustMarkIssuerPolicy
 */
@FunctionalInterface
public interface TrustMarkIssuerPolicy {

  /**
   * Tells whether the issuer of a trust mark is accepted.
   *
   * @param trustMark the trust mark
   * @param subjectTrustAnchor the Entity Configuration of the Trust Anchor of the subject's trust chain
   * @param issuerTrustAnchor the Entity Configuration of the Trust Anchor of the issuer's trust chain, which may be
   *     the same as the subject's
   * @return whether the issuer is accepted for the trust mark type
   */
  boolean isAccepted(final @NonNull TrustMarkJwt trustMark, final @NonNull EntityConfigurationJwt subjectTrustAnchor,
      final @NonNull EntityConfigurationJwt issuerTrustAnchor);

}
