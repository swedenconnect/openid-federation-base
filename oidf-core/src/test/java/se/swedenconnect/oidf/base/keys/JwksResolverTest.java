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

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.ClockSettings;
import se.swedenconnect.oidf.base.FederationException;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.FederationValidationException;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.builder.SignedJwksBuilder;
import se.swedenconnect.oidf.base.cache.MutableClock;
import se.swedenconnect.oidf.base.client.CacheMode;
import se.swedenconnect.oidf.base.client.JwksFetcher;
import se.swedenconnect.oidf.base.model.SignedJwksJwt;
import se.swedenconnect.oidf.base.model.TestJwts;

import java.net.URI;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.keys.TestCredentials.ec;
import static se.swedenconnect.oidf.base.keys.TestCredentials.keys;

/**
 * Test cases for {@link JwksResolver} and {@link EntityJwks}.
 *
 * @author Martin Lindström
 */
class JwksResolverTest {

  private static final Instant NOW = TestJwts.NOW;

  private static final EntityID RP = new EntityID(TestJwts.LEAF);

  private static final URI SIGNED = URI.create(TestJwts.LEAF + "/jwks.jose");

  private static final URI PLAIN = URI.create(TestJwts.LEAF + "/jwks.json");

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final CredentialFederationEntityKeys federationKeys = keys(NOW, ec("fed-1"));

  private final ECKey signedKey = TestJwts.key("signed-1");

  private final ECKey inlineKey = TestJwts.key("inline-1");

  private final ECKey plainKey = TestJwts.key("plain-1");

  private final StubFetcher fetcher = new StubFetcher();

  private final JwksResolver resolver = new JwksResolver(this.fetcher, null, this.clockSettings);

  @Test
  void signedJwksFirst() throws Exception {
    this.fetcher.signed.put(SIGNED, this.signedJwks(RP));
    this.fetcher.plain.put(PLAIN, new JWKSet(this.plainKey.toPublicJWK()));
    final EntityJwks keys = this.resolver.resolve(RP, this.metadata(true, true, true), this.entityKeys());
    assertThat(keys.getRepresentation()).isEqualTo(JwksRepresentation.SIGNED_JWKS_URI);
    assertThat(keys.hasKey("signed-1")).isTrue();
    assertThat(keys.getObtained()).isEqualTo(NOW);
    assertThat(keys.getUri()).isEqualTo(SIGNED);
    assertThat(this.fetcher.calls).containsExactly(SIGNED + " null");
  }

  @Test
  void fallbackToJwksButNeverToJwksUri() throws Exception {
    this.fetcher.plain.put(PLAIN, new JWKSet(this.plainKey.toPublicJWK()));
    final EntityJwks keys = this.resolver.resolve(RP, this.metadata(true, true, true), this.entityKeys());
    assertThat(keys.getRepresentation()).isEqualTo(JwksRepresentation.JWKS);
    assertThat(keys.hasKey("inline-1")).isTrue();

    assertThatThrownBy(() -> this.resolver.resolve(RP, this.metadata(true, false, true), this.entityKeys()))
        .isInstanceOf(FederationFetchException.class);
    assertThat(this.fetcher.calls).noneMatch(c -> c.startsWith(PLAIN.toString()));

    this.fetcher.signed.put(SIGNED, this.signedJwks(new EntityID("https://other.example.com")));
    assertThat(this.resolver.resolve(RP, this.metadata(true, true, false), this.entityKeys()).getRepresentation())
        .isEqualTo(JwksRepresentation.JWKS);
    assertThatThrownBy(() -> this.resolver.resolve(RP, this.metadata(true, false, true), this.entityKeys()))
        .isInstanceOf(FederationValidationException.class);
  }

  @Test
  void jwksThenJwksUri() throws Exception {
    this.fetcher.plain.put(PLAIN, new JWKSet(this.plainKey.toPublicJWK()));
    assertThat(this.resolver.resolve(RP, this.metadata(false, true, true), this.entityKeys()).getRepresentation())
        .isEqualTo(JwksRepresentation.JWKS);
    assertThat(this.fetcher.calls).isEmpty();
    final EntityJwks keys = this.resolver.resolve(RP, this.metadata(false, false, true), this.entityKeys());
    assertThat(keys.getRepresentation()).isEqualTo(JwksRepresentation.JWKS_URI);
    assertThat(keys.getUri()).isEqualTo(PLAIN);
    assertThat(keys.hasKey("plain-1")).isTrue();
    assertThat(JwksResolver.publishesKeys(this.metadata(false, false, true))).isTrue();
    assertThat(JwksResolver.publishesKeys(this.metadata(false, false, false))).isFalse();
    assertThatThrownBy(() -> this.resolver.resolve(RP, this.metadata(false, false, false), this.entityKeys()))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("no keys");
  }

  @Test
  void invalidMetadata() {
    final Map<String, Object> httpUri = Map.of("jwks_uri", "http://rp.example.com/jwks.json");
    assertThatThrownBy(() -> this.resolver.resolve(RP, httpUri, this.entityKeys()))
        .isInstanceOf(FederationValidationException.class);
    assertThatThrownBy(() -> this.resolver.resolve(RP, Map.of("jwks", "x"), this.entityKeys()))
        .isInstanceOf(FederationValidationException.class);
    assertThatThrownBy(() -> this.resolver.resolve(RP, Map.of("jwks", new JWKSet(this.inlineKey).toJSONObject(false)),
        this.entityKeys())).isInstanceOf(FederationValidationException.class).hasMessageContaining("private");
    assertThatThrownBy(() -> this.resolver.resolve(RP, Map.of("jwks", Map.of("keys", 1)), this.entityKeys()))
        .isInstanceOf(FederationValidationException.class);
    final ECKey enc = new ECKey.Builder(TestJwts.key("enc-1")).keyUse(KeyUse.ENCRYPTION).build();
    final Map<String, Object> mixed =
        Map.of("jwks", new JWKSet(List.of(enc.toPublicJWK(), this.inlineKey.toPublicJWK())).toJSONObject());
    assertThatThrownBy(() -> this.resolver.resolve(RP, mixed, this.entityKeys()))
        .isInstanceOf(FederationValidationException.class).hasMessageContaining("use");
    assertThatThrownBy(() -> new JwksResolver(this.fetcher, Duration.ofSeconds(-1), null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void refreshIsLimited() throws Exception {
    this.fetcher.plain.put(PLAIN, new JWKSet(this.plainKey.toPublicJWK()));
    final Map<String, Object> metadata = this.metadata(false, false, true);
    final EntityJwks first = this.resolver.resolve(RP, metadata, this.entityKeys());

    this.clock.advance(Duration.ofMinutes(4));
    assertThat(this.resolver.refresh(first, RP, metadata, this.entityKeys())).isSameAs(first);
    assertThat(this.fetcher.calls).hasSize(1);

    this.clock.advance(Duration.ofMinutes(1));
    final ECKey rotated = TestJwts.key("plain-2");
    this.fetcher.plain.put(PLAIN, new JWKSet(rotated.toPublicJWK()));
    final EntityJwks second = this.resolver.refresh(first, RP, metadata, this.entityKeys());
    assertThat(second.hasKey("plain-2")).isTrue();
    assertThat(second.getObtained()).isEqualTo(NOW.plus(Duration.ofMinutes(5)));
    assertThat(this.fetcher.calls).last().isEqualTo(PLAIN + " REFRESH");

    this.clock.advance(Duration.ofMinutes(5));
    this.fetcher.plain.remove(PLAIN);
    assertThat(this.resolver.refresh(second, RP, metadata, this.entityKeys())).isSameAs(second);
  }

  @Test
  void entityJwksJson() throws Exception {
    final EntityJwks keys = new EntityJwks(new JWKSet(this.inlineKey), JwksRepresentation.JWKS, null, NOW);
    assertThat(keys.getKeys().getKeys()).allMatch(k -> !k.isPrivate());
    final EntityJwks parsed = EntityJwks.parse(keys.toJson());
    assertThat(parsed.getRepresentation()).isEqualTo(JwksRepresentation.JWKS);
    assertThat(parsed.getObtained()).isEqualTo(NOW);
    assertThat(parsed.hasKey("inline-1")).isTrue();
    assertThat(parsed.hasKey("other")).isFalse();
    assertThat(parsed.getUri()).isNull();
    final EntityJwks fetched = new EntityJwks(new JWKSet(this.plainKey), JwksRepresentation.JWKS_URI, PLAIN, NOW);
    assertThat(EntityJwks.parse(fetched.toJson()).getUri()).isEqualTo(PLAIN);
    assertThatThrownBy(() -> new EntityJwks(new JWKSet(), JwksRepresentation.JWKS, PLAIN, NOW))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EntityJwks(new JWKSet(), JwksRepresentation.JWKS_URI, null, NOW))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> EntityJwks.parse("{}")).isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> EntityJwks.parse(keys.toJson().replace("JWKS", "OTHER")))
        .isInstanceOf(ParseException.class);
    assertThat(JwksRepresentation.SIGNED_JWKS_URI.getParameterName()).isEqualTo("signed_jwks_uri");
  }

  private JWKSet entityKeys() {
    return this.federationKeys.getJwkSet();
  }

  private SignedJwksJwt signedJwks(final EntityID subject) throws FederationException {
    return new FederationStatementSigner(this.federationKeys).sign(new SignedJwksBuilder(subject,
        new JWKSet(this.signedKey))
        .clockSettings(this.clockSettings)
        .lifetime(Duration.ofDays(1))
        .build());
  }

  private Map<String, Object> metadata(final boolean signed, final boolean inline, final boolean plain) {
    final Map<String, Object> metadata = new LinkedHashMap<>();
    if (signed) {
      metadata.put("signed_jwks_uri", SIGNED.toString());
    }
    if (inline) {
      metadata.put("jwks", new JWKSet(this.inlineKey.toPublicJWK()).toJSONObject());
    }
    if (plain) {
      metadata.put("jwks_uri", PLAIN.toString());
    }
    return metadata;
  }

  /**
   * A fetcher with prepared JWK Sets, which records its calls.
   */
  private static final class StubFetcher implements JwksFetcher {

    private final Map<URI, JWKSet> plain = new HashMap<>();

    private final Map<URI, SignedJwksJwt> signed = new HashMap<>();

    private final List<String> calls = new ArrayList<>();

    @Override
    public @NonNull JWKSet jwks(final @NonNull URI jwksUri, final @Nullable CacheMode cacheMode)
        throws FederationFetchException {
      this.calls.add(jwksUri + " " + cacheMode);
      final JWKSet jwks = this.plain.get(jwksUri);
      if (jwks == null) {
        throw new FederationFetchException(FetchError.connectionError("down"));
      }
      return jwks;
    }

    @Override
    public @NonNull SignedJwksJwt signedJwks(final @NonNull URI signedJwksUri, final @Nullable CacheMode cacheMode)
        throws FederationFetchException {
      this.calls.add(signedJwksUri + " " + cacheMode);
      final SignedJwksJwt jwks = this.signed.get(signedJwksUri);
      if (jwks == null) {
        throw new FederationFetchException(FetchError.connectionError("down"));
      }
      return jwks;
    }
  }

}
