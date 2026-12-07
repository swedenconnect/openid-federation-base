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
package se.swedenconnect.oidf.base.trust.peer;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.client.CacheMode;
import se.swedenconnect.oidf.base.client.JwksFetcher;
import se.swedenconnect.oidf.base.client.MetadataFetcher;
import se.swedenconnect.oidf.base.keys.JwksResolver;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;

/**
 * A {@link JwksFetcher} and {@link MetadataFetcher} for the tests of the peer registry, which gives the JWK Sets and
 * metadata put into it and fails for other URLs.
 *
 * @author Martin Lindström
 */
public final class TestJwksFetcher implements JwksFetcher, MetadataFetcher {

  /** The JWK Sets at {@code jwks_uri} URLs. */
  public final Map<URI, JWKSet> plain = new ConcurrentHashMap<>();

  /** The signed JWK Sets at {@code signed_jwks_uri} URLs. */
  public final Map<URI, SignedJwksJwt> signed = new ConcurrentHashMap<>();

  /** The metadata at metadata URLs. */
  public final Map<URI, Map<String, Object>> metadata = new ConcurrentHashMap<>();

  /** The calls made, as the URL and the cache mode. */
  public final List<String> calls = new ArrayList<>();

  /**
   * Gives a {@link JwksResolver} on a new fetcher with no keys, for tests that do not use keys.
   */
  public static JwksResolver noKeys() {
    return new TestJwksFetcher().resolver();
  }

  /**
   * Gives a {@link JwksResolver} on this fetcher.
   */
  public JwksResolver resolver() {
    return this.resolver(CLOCK);
  }

  /**
   * Gives a {@link JwksResolver} on this fetcher, with the given clock settings.
   */
  public JwksResolver resolver(final ClockSettings clockSettings) {
    return new JwksResolver(this, null, clockSettings);
  }

  /**
   * Makes a public key with a key identifier.
   */
  public static ECKey key(final String kid) {
    try {
      return new ECKeyGenerator(Curve.P_256).keyID(kid).generate().toPublicJWK();
    }
    catch (final JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public synchronized @NonNull JWKSet jwks(final @NonNull URI jwksUri, final @Nullable CacheMode cacheMode)
      throws FederationFetchException {
    this.calls.add(jwksUri + " " + cacheMode);
    final JWKSet jwks = this.plain.get(jwksUri);
    if (jwks == null) {
      throw new FederationFetchException(FetchError.connectionError("down"));
    }
    return jwks;
  }

  @Override
  public synchronized @NonNull SignedJwksJwt signedJwks(final @NonNull URI signedJwksUri,
      final @Nullable CacheMode cacheMode) throws FederationFetchException {
    this.calls.add(signedJwksUri + " " + cacheMode);
    final SignedJwksJwt jwks = this.signed.get(signedJwksUri);
    if (jwks == null) {
      throw new FederationFetchException(FetchError.connectionError("down"));
    }
    return jwks;
  }

  @Override
  public synchronized @NonNull Map<String, Object> metadata(final @NonNull URI uri, final @Nullable CacheMode cacheMode)
      throws FederationFetchException {
    this.calls.add(uri + " " + cacheMode);
    final Map<String, Object> document = this.metadata.get(uri);
    if (document == null) {
      throw new FederationFetchException(FetchError.connectionError("down"));
    }
    return document;
  }

}
