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

import se.swedenconnect.security.credential.BasicCredential;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;

import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

/**
 * Creates credentials for the tests.
 *
 * @author Martin Lindström
 */
public final class TestCredentials {

  private TestCredentials() {
  }

  /**
   * Creates an EC P-256 credential with a key id.
   */
  public static PkiCredential ec(final String kid) {
    return credential("EC", kid);
  }

  /**
   * Creates an RSA credential with a key id.
   */
  public static PkiCredential rsa(final String kid) {
    return credential("RSA", kid);
  }

  /**
   * Creates an EC credential with a key id that is active in the given period.
   */
  public static PkiCredential ec(final String kid, final Instant activeFrom, final Instant activeTo) {
    final PkiCredential credential = ec(kid);
    credential.getMetadata().setActiveFrom(activeFrom);
    credential.getMetadata().setActiveTo(activeTo);
    return credential;
  }

  /**
   * Creates federation keys of the credentials, evaluated at a fixed time.
   */
  public static CredentialFederationEntityKeys keys(final Instant now, final PkiCredential... credentials) {
    return new CredentialFederationEntityKeys(
        new PkiCredentialCollection(List.of(credentials), Clock.fixed(now, ZoneOffset.UTC)));
  }

  private static PkiCredential credential(final String algorithm, final String kid) {
    try {
      final KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
      if ("EC".equals(algorithm)) {
        generator.initialize(new ECGenParameterSpec("secp256r1"));
      }
      else {
        generator.initialize(2048);
      }
      final PkiCredential credential = new BasicCredential(generator.generateKeyPair());
      credential.getMetadata().setKeyId(kid);
      return credential;
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

}
