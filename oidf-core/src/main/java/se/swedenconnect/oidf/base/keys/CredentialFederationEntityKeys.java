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

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidf.base.FederationSigningException;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;
import se.swedenconnect.security.credential.nimbus.JwkCredentialCollection;
import se.swedenconnect.security.credential.nimbus.JwkTransformerFunction;

import java.text.ParseException;
import java.time.Instant;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Stream;

/**
 * {@link FederationEntityKeys} based on a {@link PkiCredentialCollection} from credentials-support, signing with a
 * {@link JwkCredentialCollection}.
 * <p>
 * The lifecycle of each key is given by the credential metadata ({@code active-from}, {@code active-to},
 * {@code revoked-at}) and evaluated with the clock of the collection, which should be the same clock as the one in the
 * {@code ClockSettings} used to build statements. Only credentials for signing are used, that is, credentials whose
 * {@code usage} is {@code signing} or not set. The signing credential is chosen by
 * {@link PkiCredentialCollection#getCredentialForSigning(Predicate)}.
 * </p>
 * <p>
 * The historical keys are the credentials that are no longer active, and retired keys given as public JWKs
 * ({@link #withRetiredKeys(List)}), so that the private key of a retired key does not have to be kept. The
 * {@code exp} of a credential's historical key is the time the key stopped being valid for signing: the earliest of
 * {@code expires-at} and {@code active-to}, or {@code revoked-at} if neither is set.
 * </p>
 *
 * @author Martin Lindström
 */
public class CredentialFederationEntityKeys implements FederationEntityKeys {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(CredentialFederationEntityKeys.class);

  /** Credentials for signing. */
  private static final Predicate<PkiCredential> FOR_SIGNING =
      PkiCredentialCollection.signatureUsage.or(PkiCredentialCollection.unspecifiedUsage);

  /** The credentials. */
  private final PkiCredentialCollection credentials;

  /** Creates the JWKs. */
  private final JwkTransformerFunction jwkFunction;

  /** Signs with the credentials. */
  private final JwkCredentialCollection jwkCredentials;

  /** Retired keys given as public JWKs. */
  private final List<JWK> retiredKeys;

  /** The allowed signing algorithms, in order of preference, or {@code null} for no restriction. */
  private final @Nullable List<JWSAlgorithm> allowedAlgorithms;

  /**
   * Constructor creating JWKs with {@link #defaultJwkFunction()}.
   *
   * @param credentials the credentials
   */
  public CredentialFederationEntityKeys(final @NonNull PkiCredentialCollection credentials) {
    this(credentials, defaultJwkFunction());
  }

  /**
   * Constructor.
   *
   * @param credentials the credentials
   * @param jwkFunction creates the JWKs; it must give public JWKs with a {@code kid}
   */
  public CredentialFederationEntityKeys(final @NonNull PkiCredentialCollection credentials,
      final @NonNull JwkTransformerFunction jwkFunction) {
    this(credentials, jwkFunction, List.of(), null);
  }

  /**
   * Constructor.
   *
   * @param credentials the credentials
   * @param jwkFunction creates the JWKs
   * @param retiredKeys retired keys given as public JWKs
   * @param allowedAlgorithms the allowed signing algorithms, or {@code null}
   */
  private CredentialFederationEntityKeys(final @NonNull PkiCredentialCollection credentials,
      final @NonNull JwkTransformerFunction jwkFunction, final @NonNull List<JWK> retiredKeys,
      final @Nullable List<JWSAlgorithm> allowedAlgorithms) {
    this.credentials = Objects.requireNonNull(credentials, "credentials must not be null");
    this.jwkFunction = Objects.requireNonNull(jwkFunction, "jwkFunction must not be null");
    this.jwkCredentials = new JwkCredentialCollection(credentials, jwkFunction);
    this.retiredKeys = retiredKeys;
    this.allowedAlgorithms = allowedAlgorithms;
  }

  /**
   * Gives the default function for creating JWKs: public JWKs without the certificate chain ({@code x5c}), with the
   * {@code kid} from the {@code key-id} metadata, or otherwise the JWK thumbprint.
   *
   * @return a new function
   */
  public static @NonNull JwkTransformerFunction defaultJwkFunction() {
    return JwkTransformerFunction.publicJwkFunction()
        .withRsaCustomizer(b -> b.x509CertChain(null))
        .withEcKeyCustomizer(b -> b.x509CertChain(null));
  }

  /**
   * Gives a copy of these keys with retired keys given as public JWKs. They are included in the historical keys.
   *
   * @param retiredKeys the retired keys, each with a {@code kid} and an {@code exp}
   * @return the new keys
   * @throws IllegalArgumentException if a key is private, lacks {@code kid} or {@code exp}, or has the {@code kid}
   *     of another retired key or of a credential
   */
  public @NonNull CredentialFederationEntityKeys withRetiredKeys(final @NonNull List<JWK> retiredKeys) {
    Objects.requireNonNull(retiredKeys, "retiredKeys must not be null");
    final Set<String> keyIds = new HashSet<>();
    this.credentials.getCredentials().forEach(c -> keyIds.add(c.transform(this.jwkFunction).getKeyID()));
    for (final JWK key : retiredKeys) {
      if (key.isPrivate()) {
        throw new IllegalArgumentException("Retired key %s must be a public key".formatted(key.getKeyID()));
      }
      if (key.getKeyID() == null || key.getKeyID().isEmpty()) {
        throw new IllegalArgumentException("A retired key has no kid");
      }
      if (key.getExpirationTime() == null) {
        throw new IllegalArgumentException("Retired key %s has no exp".formatted(key.getKeyID()));
      }
      if (!keyIds.add(key.getKeyID())) {
        throw new IllegalArgumentException("The kid %s of a retired key is already in use".formatted(key.getKeyID()));
      }
    }
    return new CredentialFederationEntityKeys(
        this.credentials, this.jwkFunction, List.copyOf(retiredKeys), this.allowedAlgorithms);
  }

  /**
   * Gives a copy of these keys that signs only with the given algorithms. A credential that supports none of them is
   * not used for signing. See {@link JwkCredentialCollection#supportsAlgorithm(JWSAlgorithm)}.
   *
   * @param allowedAlgorithms the allowed algorithms, in order of preference
   * @return the new keys
   * @throws IllegalArgumentException if the list is empty
   */
  public @NonNull CredentialFederationEntityKeys withAllowedAlgorithms(
      final @NonNull List<JWSAlgorithm> allowedAlgorithms) {
    if (Objects.requireNonNull(allowedAlgorithms, "allowedAlgorithms must not be null").isEmpty()) {
      throw new IllegalArgumentException("allowedAlgorithms must not be empty");
    }
    return new CredentialFederationEntityKeys(
        this.credentials, this.jwkFunction, this.retiredKeys, List.copyOf(allowedAlgorithms));
  }

  /**
   * Gets the public keys of the signing credentials that are active or not yet active.
   */
  @Override
  public @NonNull JWKSet getJwkSet() {
    return new JWKSet(this.credentials.getCredentialsToPublish().stream()
        .filter(FOR_SIGNING)
        .map(c -> c.transform(this.jwkFunction).toPublicJWK())
        .toList());
  }

  /**
   * Gets the public keys of the signing credentials that are no longer active, with {@code exp} as described for the
   * class, followed by the retired keys.
   *
   * @throws IllegalStateException if two keys have the same {@code kid}, which happens if a credential has been added
   *     with the {@code kid} of a retired key
   */
  @Override
  public @NonNull JWKSet getHistoricalKeys() {
    final List<JWK> keys = Stream.concat(
        this.credentials.getNoLongerActiveCredentials().stream()
            .filter(FOR_SIGNING)
            .map(c -> withExpirationTime(c.transform(this.jwkFunction).toPublicJWK(), historicalExpirationTime(c))),
        this.retiredKeys.stream()).toList();
    final Set<String> keyIds = new HashSet<>();
    for (final JWK key : keys) {
      if (!keyIds.add(key.getKeyID())) {
        throw new IllegalStateException("Two historical keys have the kid " + key.getKeyID());
      }
    }
    return new JWKSet(keys);
  }

  /**
   * Gets the {@code kid} of the credential that is chosen for signing, among the credentials that support one of the
   * allowed algorithms, or any signature algorithm if no algorithms are set.
   */
  @Override
  public @Nullable String getSigningKeyId() {
    final List<JWSAlgorithm> algorithms = this.allowedAlgorithms != null
        ? this.allowedAlgorithms
        : List.copyOf(JWSAlgorithm.Family.SIGNATURE);
    final PkiCredential credential = this.credentials.getCredentialForSigning(
        c -> algorithms.stream().anyMatch(a -> JwkCredentialCollection.supportsAlgorithm(a).test(c)));
    return credential != null ? credential.transform(this.jwkFunction).getKeyID() : null;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull SignedJWT sign(final @NonNull JWTClaimsSet claims, final @NonNull JOSEObjectType type)
      throws FederationSigningException {
    try {
      return signed(this.jwkCredentials.sign(claims, Objects.requireNonNull(type, "type must not be null"),
          this.allowedAlgorithms, null));
    }
    catch (final JOSEException e) {
      throw new FederationSigningException("Failed to sign %s: %s".formatted(type, e.getMessage()), e);
    }
  }

  /**
   * Signs with a credential that supports one of the preferred algorithms, if there is one, and otherwise as
   * {@link #sign(JWTClaimsSet, JOSEObjectType)} does. When allowed algorithms are set, only preferred algorithms that
   * are also allowed are tried, in the order of the allowed algorithms.
   */
  @Override
  public @NonNull SignedJWT sign(final @NonNull JWTClaimsSet claims, final @NonNull JOSEObjectType type,
      final @NonNull List<JWSAlgorithm> preferredAlgorithms) throws FederationSigningException {
    Objects.requireNonNull(preferredAlgorithms, "preferredAlgorithms must not be null");
    final List<JWSAlgorithm> candidates = this.allowedAlgorithms != null
        ? this.allowedAlgorithms.stream().filter(preferredAlgorithms::contains).toList()
        : preferredAlgorithms;
    if (candidates.isEmpty() || this.credentials.getCredentialForSigning(
        c -> candidates.stream().anyMatch(a -> JwkCredentialCollection.supportsAlgorithm(a).test(c))) == null) {
      return this.sign(claims, type);
    }
    try {
      return signed(this.jwkCredentials.sign(claims, Objects.requireNonNull(type, "type must not be null"),
          candidates));
    }
    catch (final JOSEException e) {
      throw new FederationSigningException("Failed to sign %s: %s".formatted(type, e.getMessage()), e);
    }
  }

  /**
   * Logs a signature at TRACE.
   *
   * @param jwt the signed JWT
   * @return the signed JWT
   */
  private static @NonNull SignedJWT signed(final @NonNull SignedJWT jwt) {
    if (log.isTraceEnabled()) {
      log.trace("Signed a {} with the key {} ({}) for iss {} and sub {}", jwt.getHeader().getType(),
          jwt.getHeader().getKeyID(), jwt.getHeader().getAlgorithm(), claim(jwt, "iss"), claim(jwt, "sub"));
    }
    return jwt;
  }

  /**
   * Gets a claim of a signed JWT for the log.
   *
   * @param jwt the signed JWT
   * @param name the claim name
   * @return the value, or {@code null}
   */
  private static @Nullable Object claim(final @NonNull SignedJWT jwt, final @NonNull String name) {
    try {
      return jwt.getJWTClaimsSet().getClaim(name);
    }
    catch (final ParseException e) {
      return null;
    }
  }

  /**
   * Gets the time a credential that is no longer active stopped being valid for signing: the earliest of
   * {@code expires-at} and {@code active-to}, or {@code revoked-at} if neither is set.
   *
   * @param credential the credential, which is no longer active
   * @return the time
   */
  private static @NonNull Instant historicalExpirationTime(final @NonNull PkiCredential credential) {
    final PkiCredential.Metadata metadata = credential.getMetadata();
    return Stream.of(metadata.getExpiresAt(), metadata.getActiveTo())
        .filter(Objects::nonNull)
        .min(Instant::compareTo)
        .orElseGet(() -> Objects.requireNonNull(metadata.getRevokedAt(),
            "A credential that is no longer active has active-to or revoked-at"));
  }

  /**
   * Gives a copy of a JWK with another {@code exp}.
   *
   * @param key the JWK, an RSA or EC key as created by {@link JwkTransformerFunction}
   * @param expirationTime the expiration time
   * @return the new JWK
   */
  private static @NonNull JWK withExpirationTime(final @NonNull JWK key, final @NonNull Instant expirationTime) {
    final Date exp = Date.from(expirationTime);
    if (key instanceof final RSAKey rsaKey) {
      return new RSAKey.Builder(rsaKey).expirationTime(exp).build();
    }
    else if (key instanceof final ECKey ecKey) {
      return new ECKey.Builder(ecKey).expirationTime(exp).build();
    }
    throw new IllegalStateException("Unsupported key type " + key.getKeyType());
  }

}
