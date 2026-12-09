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

/**
 * The error codes of {@code oidf-trust}, in addition to those of {@link se.swedenconnect.oidf.base.ErrorCodes}.
 *
 * @author Martin Lindström
 */
public final class TrustErrorCodes {

  /** No valid trust chain was found, for an entity, a trust mark issuer or a federation resolver. */
  public static final String NO_TRUST_CHAIN = "error.oidf.no-trust-chain";

  /** A trust chain build used up its requests before a chain was found. */
  public static final String REQUEST_LIMIT_REACHED = "error.oidf.request-limit-reached";

  /** A trust chain failed validation. */
  public static final String INVALID_TRUST_CHAIN = "error.oidf.invalid-trust-chain";

  /** Metadata policies could not be combined or applied, or removed all metadata. */
  public static final String METADATA_RESOLUTION_FAILED = "error.oidf.metadata-resolution-failed";

  /** A trust mark was rejected, since its issuer has no valid trust chain. */
  public static final String TRUST_MARK_ISSUER_NOT_TRUSTED = "error.oidf.trust-mark-issuer-not-trusted";

  /** A trust mark was rejected, since its issuer is not accepted for the trust mark type. */
  public static final String TRUST_MARK_ISSUER_NOT_ACCEPTED = "error.oidf.trust-mark-issuer-not-accepted";

  /** A trust mark was rejected, since its status could not be obtained. */
  public static final String TRUST_MARK_STATUS_UNAVAILABLE = "error.oidf.trust-mark-status-unavailable";

  /** A trust mark was rejected, since its status is not active. */
  public static final String TRUST_MARK_NOT_ACTIVE = "error.oidf.trust-mark-not-active";

  /** A resolve response is signed with a key that the federation resolver is not known to have. */
  public static final String UNKNOWN_RESOLVER_KEY = "error.oidf.unknown-resolver-key";

  /** A resolve response with the wrong issuer or subject, or a {@code trust_chain} that is not valid. */
  public static final String INVALID_RESOLVE_RESPONSE = "error.oidf.invalid-resolve-response";

  /**
   * Hidden constructor.
   */
  private TrustErrorCodes() {
  }

}
