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
package se.swedenconnect.oidf.base.nimbus.federation;

import org.jspecify.annotations.NonNull;

import java.util.Objects;

/**
 * The {@code status} of a Trust Mark Status Response (OpenID Federation 1.0, Section 8.4.2). Values other than those
 * defined by the specification may be used.
 *
 * @param value the status value
 * @author Martin Lindström
 */
public record TrustMarkStatus(@NonNull String value) {

  /** The trust mark is active. */
  public static final TrustMarkStatus ACTIVE = new TrustMarkStatus("active");

  /** The trust mark has expired. */
  public static final TrustMarkStatus EXPIRED = new TrustMarkStatus("expired");

  /** The trust mark was revoked. */
  public static final TrustMarkStatus REVOKED = new TrustMarkStatus("revoked");

  /** Signature validation failed or another error was detected. */
  public static final TrustMarkStatus INVALID = new TrustMarkStatus("invalid");

  /**
   * Constructor.
   *
   * @param value the status value
   */
  public TrustMarkStatus {
    Objects.requireNonNull(value, "value must not be null");
  }

}
