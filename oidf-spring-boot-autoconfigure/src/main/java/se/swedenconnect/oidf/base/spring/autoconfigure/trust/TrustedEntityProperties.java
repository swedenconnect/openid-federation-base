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
package se.swedenconnect.oidf.base.spring.autoconfigure.trust;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.core.io.Resource;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;
import se.swedenconnect.oidf.base.spring.autoconfigure.ValidatableProperties;

import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/**
 * An entity trusted with configured keys, for example a Trust Anchor, a resolver or a trust mark owner. The keys are
 * given as a JWK Set, as a JWK Set file, or as a list of certificates and public keys, each with a key identifier. The
 * forms can be combined.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class TrustedEntityProperties implements ValidatableProperties {

  /**
   * The entity identifier.
   */
  private @Nullable String entityId;

  /**
   * The keys as a JWK Set in JSON.
   */
  private @Nullable String jwks;

  /**
   * A file with the keys as a JWK Set.
   */
  private @Nullable Resource jwksResource;

  /**
   * The keys as certificates or public keys, each with a key identifier.
   */
  private @NonNull List<KeyProperties> keys = new ArrayList<>();

  /**
   * Gets the entity identifier.
   *
   * @return the entity identifier, or {@code null} if not set
   */
  public @Nullable String getEntityId() {
    return this.entityId;
  }

  /**
   * Sets the entity identifier.
   *
   * @param entityId the entity identifier
   */
  public void setEntityId(final @Nullable String entityId) {
    this.entityId = entityId;
  }

  /**
   * Gets the keys as a JWK Set in JSON.
   *
   * @return the JSON, or {@code null} if not set
   */
  public @Nullable String getJwks() {
    return this.jwks;
  }

  /**
   * Sets the keys as a JWK Set in JSON.
   *
   * @param jwks the JSON
   */
  public void setJwks(final @Nullable String jwks) {
    this.jwks = jwks;
  }

  /**
   * Gets the file with the keys as a JWK Set.
   *
   * @return the file, or {@code null} if not set
   */
  public @Nullable Resource getJwksResource() {
    return this.jwksResource;
  }

  /**
   * Sets the file with the keys as a JWK Set.
   *
   * @param jwksResource the file
   */
  public void setJwksResource(final @Nullable Resource jwksResource) {
    this.jwksResource = jwksResource;
  }

  /**
   * Gets the keys as certificates or public keys.
   *
   * @return the keys
   */
  public @NonNull List<KeyProperties> getKeys() {
    return this.keys;
  }

  /**
   * Sets the keys as certificates or public keys.
   *
   * @param keys the keys
   */
  public void setKeys(final @NonNull List<KeyProperties> keys) {
    this.keys = keys;
  }

  /**
   * Tells whether any keys are given.
   *
   * @return whether keys are given
   */
  public boolean hasKeys() {
    return this.jwks != null || this.jwksResource != null || !this.keys.isEmpty();
  }

  /**
   * Tells whether keys must be given. They are, unless a subclass says otherwise.
   *
   * @return whether keys must be given
   */
  protected boolean isKeysRequired() {
    return true;
  }

  /**
   * Checks the settings: a valid entity identifier, keys if they are required, and a key identifier and either a
   * certificate or a public key for each key.
   *
   * @param property the full property that holds this object
   * @throws IllegalArgumentException if the settings are not valid
   */
  @Override
  public void validate(final @NonNull String property) throws IllegalArgumentException {
    validateEntityId(this.entityId, property + ".entity-id");
    if (this.isKeysRequired() && !this.hasKeys()) {
      throw new IllegalArgumentException("%s has no keys, give jwks, jwks-resource or keys".formatted(property));
    }
    for (int i = 0; i < this.keys.size(); i++) {
      this.keys.get(i).validate("%s.keys[%d]".formatted(property, i));
    }
  }

  /**
   * Checks that a value is a valid entity identifier.
   *
   * @param value the value
   * @param property the property, for the message
   * @throws IllegalArgumentException if the value is not a valid entity identifier
   */
  public static void validateEntityId(final @Nullable String value, final @NonNull String property)
      throws IllegalArgumentException {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("%s is required".formatted(property));
    }
    try {
      EntityIdentifierUtils.parse(value);
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new IllegalArgumentException(
          "%s is not a valid entity identifier: %s".formatted(property, e.getMessage()), e);
    }
  }

  /**
   * A key given as a certificate or a public key, with its key identifier.
   */
  public static class KeyProperties implements ValidatableProperties {

    /**
     * The key identifier, which statements signed with the key have in their kid header.
     */
    private @Nullable String kid;

    /**
     * The certificate of the key, as a location of a PEM or DER file, or as PEM content.
     */
    private @Nullable X509Certificate certificate;

    /**
     * The public key, as a location of a PEM file, or as PEM content.
     */
    private @Nullable PublicKey publicKey;

    /**
     * Gets the key identifier.
     *
     * @return the key identifier, or {@code null} if not set
     */
    public @Nullable String getKid() {
      return this.kid;
    }

    /**
     * Sets the key identifier.
     *
     * @param kid the key identifier
     */
    public void setKid(final @Nullable String kid) {
      this.kid = kid;
    }

    /**
     * Gets the certificate.
     *
     * @return the certificate, or {@code null} if not set
     */
    public @Nullable X509Certificate getCertificate() {
      return this.certificate;
    }

    /**
     * Sets the certificate.
     *
     * @param certificate the certificate
     */
    public void setCertificate(final @Nullable X509Certificate certificate) {
      this.certificate = certificate;
    }

    /**
     * Gets the public key.
     *
     * @return the public key, or {@code null} if not set
     */
    public @Nullable PublicKey getPublicKey() {
      return this.publicKey;
    }

    /**
     * Sets the public key.
     *
     * @param publicKey the public key
     */
    public void setPublicKey(final @Nullable PublicKey publicKey) {
      this.publicKey = publicKey;
    }

    /**
     * Checks that the key has a key identifier and either a certificate or a public key.
     *
     * @param property the full property that holds the key
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      if (this.kid == null || this.kid.isBlank()) {
        throw new IllegalArgumentException("%s.kid is required".formatted(property));
      }
      if ((this.certificate == null) == (this.publicKey == null)) {
        throw new IllegalArgumentException("%s must have either a certificate or a public key".formatted(property));
      }
    }
  }

}
