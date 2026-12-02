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
package se.swedenconnect.oidf.base.keys;

import org.jspecify.annotations.NonNull;

/**
 * The ways the keys of an Entity Type are published in its metadata (OpenID Federation 1.0, Section 5.2.1).
 *
 * @author Martin Lindström
 */
public enum JwksRepresentation {

  /** The JWK Set in the metadata, {@code jwks}, protected by the trust chain. */
  JWKS("jwks"),

  /** A JWK Set at a URL, {@code jwks_uri}, protected by TLS only. */
  JWKS_URI("jwks_uri"),

  /** A signed JWK Set at a URL, {@code signed_jwks_uri}, signed with a Federation Entity Key. */
  SIGNED_JWKS_URI("signed_jwks_uri");

  /** The name of the metadata parameter. */
  private final String parameterName;

  /**
   * Constructor.
   *
   * @param parameterName the name of the metadata parameter
   */
  JwksRepresentation(final @NonNull String parameterName) {
    this.parameterName = parameterName;
  }

  /**
   * Gets the name of the metadata parameter.
   *
   * @return the name
   */
  public @NonNull String getParameterName() {
    return this.parameterName;
  }

}
