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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.EntityIdentifierUtils;
import se.swedenconnect.oidf.base.InvalidEntityIdentifierException;

import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * An entity that is trusted directly, with keys from configuration rather than from a trust chain. It is typically a
 * Trust Anchor, but may be any entity that is trusted on its own, such as an Intermediate Entity or a resolver. A
 * trust chain that ends at a trusted entity has its last Entity Configuration verified with these keys (OpenID
 * Federation 1.0, Section 10.2).
 * <p>
 * The keys are given as a JWK Set to the constructor, or with the {@link #builder(EntityID) builder} also as X.509
 * certificates or public keys. Since statements are verified with the key named by their {@code kid} header, every
 * key has a key identifier: a JWK carries its own, and a certificate or public key is given with one. Only public
 * RSA and EC keys are accepted.
 * </p>
 *
 * @author Martin Lindström
 */
@SuppressWarnings("ClassCanBeRecord")
public final class TrustedEntity {

  /** The entity identifier. */
  private final EntityID entityId;

  /** The public keys. */
  private final JWKSet keys;

  /**
   * Constructor.
   *
   * @param entityId the entity identifier
   * @param keys the public keys, each a public RSA or EC key with a key identifier
   * @throws IllegalArgumentException if the entity identifier is invalid, there are no keys, a key is not accepted, or
   *     two keys have the same key identifier
   */
  public TrustedEntity(final @NonNull EntityID entityId, final @NonNull JWKSet keys) {
    this.entityId = checkEntityId(entityId);
    final Set<String> kids = new HashSet<>();
    for (final JWK key : Objects.requireNonNull(keys, "keys must not be null").getKeys()) {
      checkKey(key, entityId);
      if (!kids.add(key.getKeyID())) {
        throw new IllegalArgumentException("kid %s appears twice for %s".formatted(key.getKeyID(), entityId));
      }
    }
    if (kids.isEmpty()) {
      throw new IllegalArgumentException("A trusted entity must have at least one key");
    }
    this.keys = new JWKSet(keys.getKeys());
  }

  /**
   * Creates a builder, for keys given as X.509 certificates, public keys or JWKs.
   *
   * @param entityId the entity identifier of the trusted entity
   * @return the builder
   * @throws IllegalArgumentException if the entity identifier is invalid
   */
  public static @NonNull Builder builder(final @NonNull EntityID entityId) {
    return new Builder(entityId);
  }

  /**
   * Gets the entity identifier.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntityId() {
    return this.entityId;
  }

  /**
   * Gets the public keys.
   *
   * @return the keys, each with a key identifier
   */
  public @NonNull JWKSet getKeys() {
    return this.keys;
  }

  /**
   * Checks an entity identifier.
   *
   * @param entityId the entity identifier
   * @return the entity identifier
   * @throws IllegalArgumentException if the entity identifier is invalid
   */
  private static @NonNull EntityID checkEntityId(final @NonNull EntityID entityId) {
    try {
      EntityIdentifierUtils.validate(Objects.requireNonNull(entityId, "entityId must not be null"));
      return entityId;
    }
    catch (final InvalidEntityIdentifierException e) {
      throw new IllegalArgumentException("Invalid entityId: " + e.getMessage(), e);
    }
  }

  /**
   * Checks that a key is a public RSA or EC key with a key identifier.
   *
   * @param key the key
   * @param entityId the entity identifier, for the message
   * @throws IllegalArgumentException if the key is not accepted
   */
  private static void checkKey(final @NonNull JWK key, final @NonNull EntityID entityId) {
    Objects.requireNonNull(key, "key must not be null");
    if (!(key instanceof RSAKey) && !(key instanceof ECKey)) {
      throw new IllegalArgumentException("Key %s is a %s key; only RSA and EC keys are accepted"
          .formatted(key.getKeyID(), key.getKeyType()));
    }
    if (key.isPrivate()) {
      throw new IllegalArgumentException(
          "Key %s is a private key; a trusted entity is given public keys only".formatted(key.getKeyID()));
    }
    if (key.getKeyID() == null || key.getKeyID().isBlank()) {
      throw new IllegalArgumentException("A key of %s has no kid".formatted(entityId));
    }
  }

  /**
   * Gives the entity identifier and the key identifiers, for logging.
   */
  @Override
  public @NonNull String toString() {
    return "TrustedEntity[%s, kids=%s]".formatted(this.entityId,
        this.keys.getKeys().stream().map(JWK::getKeyID).toList());
  }

  /**
   * Builder for {@link TrustedEntity}.
   */
  public static final class Builder {

    /** The entity identifier. */
    private final EntityID entityId;

    /** The keys added. */
    private final List<JWK> keys = new ArrayList<>();

    /**
     * Constructor.
     *
     * @param entityId the entity identifier
     */
    private Builder(final @NonNull EntityID entityId) {
      this.entityId = checkEntityId(entityId);
    }

    /**
     * Adds the keys of a JWK Set. Each key must have a key identifier, and be a public RSA or EC key.
     *
     * @param jwkSet the keys
     * @return this builder
     * @throws IllegalArgumentException if a key has no key identifier, is a private key or is not an RSA or EC key
     */
    public @NonNull Builder jwkSet(final @NonNull JWKSet jwkSet) {
      for (final JWK key : Objects.requireNonNull(jwkSet, "jwkSet must not be null").getKeys()) {
        this.jwk(key);
      }
      return this;
    }

    /**
     * Adds a key.
     *
     * @param jwk the key, a public RSA or EC key with a key identifier
     * @return this builder
     * @throws IllegalArgumentException if the key has no key identifier, is a private key or is not an RSA or EC key
     */
    public @NonNull Builder jwk(final @NonNull JWK jwk) {
      checkKey(jwk, this.entityId);
      this.keys.add(jwk);
      return this;
    }

    /**
     * Adds the public key of an X.509 certificate. The certificate is kept as the {@code x5c} of the key.
     *
     * @param kid the key identifier that statements signed with the key have in their {@code kid} header
     * @param certificate the certificate
     * @return this builder
     * @throws IllegalArgumentException if the key is not an RSA or EC key
     */
    public @NonNull Builder certificate(final @NonNull String kid, final @NonNull X509Certificate certificate) {
      Objects.requireNonNull(certificate, "certificate must not be null");
      try {
        return this.jwk(withKid(JWK.parse(certificate), kid));
      }
      catch (final JOSEException e) {
        throw new IllegalArgumentException("The key of the certificate is not supported: " + e.getMessage(), e);
      }
    }

    /**
     * Adds a public key.
     *
     * @param kid the key identifier that statements signed with the key have in their {@code kid} header
     * @param publicKey the public key
     * @return this builder
     * @throws IllegalArgumentException if the key is not an RSA or EC key
     */
    public @NonNull Builder publicKey(final @NonNull String kid, final @NonNull PublicKey publicKey) {
      Objects.requireNonNull(publicKey, "publicKey must not be null");
      if (publicKey instanceof final RSAPublicKey rsa) {
        return this.jwk(new RSAKey.Builder(rsa).keyID(checkKid(kid)).build());
      }
      if (publicKey instanceof final ECPublicKey ec) {
        try {
          return this.jwk(new ECKey.Builder(Curve.forECParameterSpec(ec.getParams()), ec)
              .keyID(checkKid(kid)).build());
        }
        catch (final IllegalArgumentException | NullPointerException e) {
          throw new IllegalArgumentException("The EC curve of the key is not supported", e);
        }
      }
      throw new IllegalArgumentException("A %s key is not supported; only RSA and EC keys are accepted"
          .formatted(publicKey.getAlgorithm()));
    }

    /**
     * Builds the trusted entity.
     *
     * @return the trusted entity
     * @throws IllegalArgumentException if no key was added, or two keys have the same key identifier
     */
    public @NonNull TrustedEntity build() {
      return new TrustedEntity(this.entityId, new JWKSet(this.keys));
    }

    /**
     * Gives a copy of a key with a key identifier.
     *
     * @param jwk the key
     * @param kid the key identifier
     * @return the key with the key identifier
     */
    private static @NonNull JWK withKid(final @NonNull JWK jwk, final @NonNull String kid) {
      if (jwk instanceof final RSAKey rsa) {
        return new RSAKey.Builder(rsa).keyID(checkKid(kid)).build();
      }
      if (jwk instanceof final ECKey ec) {
        return new ECKey.Builder(ec).keyID(checkKid(kid)).build();
      }
      throw new IllegalArgumentException(
          "A %s key is not supported; only RSA and EC keys are accepted".formatted(jwk.getKeyType()));
    }

    /**
     * Checks a key identifier.
     *
     * @param kid the key identifier
     * @return the key identifier
     */
    private static @NonNull String checkKid(final @NonNull String kid) {
      if (Objects.requireNonNull(kid, "kid must not be null").isBlank()) {
        throw new IllegalArgumentException("kid must not be blank");
      }
      return kid;
    }
  }

}
