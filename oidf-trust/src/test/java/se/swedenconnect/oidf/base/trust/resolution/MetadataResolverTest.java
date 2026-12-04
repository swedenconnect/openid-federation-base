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
package se.swedenconnect.oidf.base.trust.resolution;

import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.client.ClientMetadata;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidf.base.builder.EntityConfigurationBuilder;
import se.swedenconnect.oidf.base.FederationStatementSigner;
import se.swedenconnect.oidf.base.builder.SubordinateStatementBuilder;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.model.SubordinateStatementJwt;
import se.swedenconnect.oidf.base.nimbus.federation.TrustChainConstraints;
import se.swedenconnect.oidf.base.nimbus.metadata.FederationEntityMetadata;
import se.swedenconnect.oidf.base.trust.TrustChain;
import se.swedenconnect.security.credential.BasicCredential;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;

import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static se.swedenconnect.oidf.base.trust.TestFederation.CLOCK;
import static se.swedenconnect.oidf.base.trust.TestFederation.NOW;

/**
 * Test cases for {@link MetadataResolver}. The chains are built directly with the statement builders; signatures are
 * not checked by the resolver.
 *
 * @author Martin Lindström
 */
class MetadataResolverTest {

  private static final EntityID TA = new EntityID("https://ta.example.com");

  private static final EntityID IM = new EntityID("https://im.example.com");

  private static final EntityID LEAF = new EntityID("https://rp.example.com");

  private static final String RP = EntityType.OPENID_RELYING_PARTY.getValue();

  private static final String OP = EntityType.OPENID_PROVIDER.getValue();

  private static final String FE = EntityType.FEDERATION_ENTITY.getValue();

  private final CredentialFederationEntityKeys keys = keys();

  private final FederationStatementSigner signer = new FederationStatementSigner(this.keys);

  private final MetadataResolver resolver = new MetadataResolver();

  @Test
  void noPolicies() throws Exception {
    final Map<String, Map<String, Object>> metadata = Map.of(RP, Map.of("client_name", "Example"));
    final ResolvedMetadata resolved = this.resolver.resolve(this.chain(metadata, null, null));
    assertThat(resolved.getMetadata()).isEqualTo(metadata);
    assertThat(resolved.getMetadata(EntityType.OPENID_RELYING_PARTY)).containsEntry("client_name", "Example");
    assertThat(resolved.getMetadata(EntityType.OPENID_PROVIDER)).isNull();
    assertThat(resolved.getEntityTypes()).containsExactly(RP);
  }

  @Test
  void metadataAsNimbusClasses() throws Exception {
    final ResolvedMetadata resolved = this.resolver.resolve(this.chain(Map.of(
        RP, Map.of("client_name", "Example", "redirect_uris", List.of("https://rp.example.com/cb")),
        OP, Map.of("issuer", "https://rp.example.com", "jwks_uri", "https://rp.example.com/jwks",
            "subject_types_supported", List.of("public"), "response_types_supported", List.of("code"),
            "id_token_signing_alg_values_supported", List.of("ES256"),
            "authorization_endpoint", "https://rp.example.com/authorize"),
        FE, Map.of("organization_name", "Example")), null, null));

    final OIDCClientMetadata rp = resolved.getMetadata(EntityType.OPENID_RELYING_PARTY, OIDCClientMetadata.class);
    assertThat(rp).isNotNull();
    assertThat(rp.getName()).isEqualTo("Example");
    final OIDCProviderMetadata op = resolved.getMetadata(EntityType.OPENID_PROVIDER, OIDCProviderMetadata.class);
    assertThat(op).isNotNull();
    assertThat(op.getIssuer().getValue()).isEqualTo("https://rp.example.com");
    final FederationEntityMetadata fe =
        resolved.getMetadata(EntityType.FEDERATION_ENTITY, FederationEntityMetadata.class);
    assertThat(fe).isNotNull();
    assertThat(fe.getOrganizationName()).isEqualTo("Example");
    assertThat(resolved.getMetadata(EntityType.OAUTH_CLIENT, ClientMetadata.class)).isNull();

    assertThatThrownBy(() -> resolved.getMetadata(EntityType.OPENID_PROVIDER, OIDCClientMetadata.class))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> resolved.getMetadata(new EntityType("https://example.com/type"), Object.class))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void metadataThatCannotBeParsed() throws Exception {
    final ResolvedMetadata resolved =
        this.resolver.resolve(this.chain(Map.of(OP, Map.of("issuer", "https://rp.example.com")), null, null));
    assertThatThrownBy(() -> resolved.getMetadata(EntityType.OPENID_PROVIDER, OIDCProviderMetadata.class))
        .isInstanceOf(ParseException.class);
  }

  @Test
  void trustAnchorAsSubject() throws Exception {
    final EntityConfigurationJwt ta = this.signer.sign(new EntityConfigurationBuilder(TA).clockSettings(CLOCK)
        .jwks(this.keys.getJwkSet()).metadata(EntityType.FEDERATION_ENTITY, Map.of("organization_name", "TA")).build());
    assertThat(this.resolver.resolve(new TrustChain(ta, List.of(), ta)).getMetadata())
        .isEqualTo(Map.of(FE, Map.of("organization_name", "TA")));
  }

  @Test
  void metadataFromSuperiorOverridesAndIsAppliedBeforePolicy() throws Exception {
    final Statement im = new Statement()
        .metadata(RP, Map.of("client_name", "From IM", "contacts", List.of("ops@im.example.com")))
        .metadata(OP, Map.of("issuer", "https://rp.example.com"))
        .rpPolicy(Map.of("client_name", Map.of("one_of", List.of("From IM"))));

    final ResolvedMetadata resolved = this.resolver.resolve(
        this.chain(Map.of(RP, Map.of("client_name", "Own", "logo_uri", "https://rp.example.com/logo.png")), im, null));
    assertThat(resolved.getMetadata()).containsOnlyKeys(RP);
    assertThat(resolved.getMetadata(EntityType.OPENID_RELYING_PARTY)).isEqualTo(Map.of("client_name", "From IM",
        "contacts", List.of("ops@im.example.com"), "logo_uri", "https://rp.example.com/logo.png"));
  }

  @Test
  void policiesCombinedOverLevels() throws Exception {
    final Statement ta = new Statement().rpPolicy(Map.of(
        "grant_types", Map.of("subset_of", List.of("authorization_code", "refresh_token", "implicit")),
        "token_endpoint_auth_method", Map.of("default", "private_key_jwt"),
        "scope", Map.of("subset_of", List.of("openid", "profile", "email"))));
    final Statement im = new Statement().rpPolicy(Map.of(
        "grant_types", Map.of("subset_of", List.of("authorization_code", "refresh_token")),
        "scope", Map.of("superset_of", List.of("openid"))));

    final ResolvedMetadata resolved = this.resolver.resolve(this.chain(Map.of(RP, Map.of(
        "grant_types", List.of("authorization_code", "implicit"),
        "scope", "openid profile phone")), im, ta));
    assertThat(resolved.getMetadata(EntityType.OPENID_RELYING_PARTY)).isEqualTo(Map.of(
        "grant_types", List.of("authorization_code"),
        "token_endpoint_auth_method", "private_key_jwt",
        "scope", "openid profile"));
  }

  @Test
  void policyConflict() {
    final Statement ta = new Statement().rpPolicy(Map.of("client_name", Map.of("value", "A")));
    final Statement im = new Statement().rpPolicy(Map.of("client_name", Map.of("value", "B")));
    assertThatThrownBy(() -> this.resolver.resolve(this.chain(Map.of(RP, Map.of()), im, ta)))
        .isInstanceOf(MetadataResolutionException.class).hasMessageContaining("cannot be combined");
  }

  @Test
  void metadataDoesNotComplyWithPolicy() {
    final Statement im = new Statement().rpPolicy(Map.of("client_name", Map.of("essential", true)));
    assertThatThrownBy(() -> this.resolver.resolve(this.chain(Map.of(RP, Map.of()), im, null)))
        .isInstanceOf(MetadataResolutionException.class).hasMessageContaining("does not comply");
  }

  @Test
  void metadataPolicyCritAppliesToTheWholeChain() throws Exception {
    final Statement ta = new Statement().rpPolicy(Map.of("client_name", Map.of("regexp", "^A")));
    assertThat(this.resolver.resolve(this.chain(Map.of(RP, Map.of("client_name", "B")), new Statement(), ta))
        .getMetadata(EntityType.OPENID_RELYING_PARTY)).containsEntry("client_name", "B");

    final Statement im = new Statement().crit(List.of("regexp"));
    assertThatThrownBy(() -> this.resolver.resolve(this.chain(Map.of(RP, Map.of("client_name", "B")), im, ta)))
        .isInstanceOf(MetadataResolutionException.class).hasMessageContaining("regexp");
  }

  @Test
  void allowedEntityTypes() throws Exception {
    final Statement ta = new Statement().constraints(new TrustChainConstraints(null, null, null, List.of(RP)));
    final ResolvedMetadata resolved = this.resolver.resolve(this.chain(
        Map.of(RP, Map.of("client_name", "x"), OP, Map.of("issuer", "x"), FE, Map.of("organization_name", "x")),
        new Statement(), ta));
    assertThat(resolved.getEntityTypes()).containsExactlyInAnyOrder(RP, FE);
  }

  @Test
  void allowedEntityTypesLeavingNoMetadata() {
    final Statement ta = new Statement().constraints(new TrustChainConstraints(null, null, null, List.of(RP)));
    assertThatThrownBy(() -> this.resolver.resolve(this.chain(Map.of(OP, Map.of("issuer", "x")), new Statement(), ta)))
        .isInstanceOf(MetadataResolutionException.class).hasMessageContaining("no metadata is left");
  }

  @Test
  void allowedEntityTypesLeavingFederationEntity() throws Exception {
    final Statement ta = new Statement().constraints(new TrustChainConstraints(null, null, null, List.of(RP)));
    assertThat(this.resolver.resolve(this.chain(
        Map.of(OP, Map.of("issuer", "x"), FE, Map.of("organization_name", "x")), new Statement(), ta))
        .getEntityTypes()).containsExactly(FE);
  }

  @Test
  void onlyFederationEntityIsKept() throws Exception {
    final Statement ta = new Statement().constraints(new TrustChainConstraints(null, null, null, List.of()));
    assertThat(this.resolver.resolve(this.chain(Map.of(FE, Map.of("organization_name", "x")), new Statement(), ta))
        .getEntityTypes()).containsExactly(FE);
  }

  @Test
  void constraintsAreChecked() {
    final Statement ta = new Statement().constraints(new TrustChainConstraints(0, null, null, null));
    assertThatThrownBy(() -> this.resolver.resolve(this.chain(Map.of(RP, Map.of()), new Statement(), ta)))
        .isInstanceOf(MetadataResolutionException.class).hasMessageContaining("max_path_length");
  }

  /**
   * Builds a chain LEAF, IM, TA, or LEAF, TA when no statement from TA about IM is given.
   */
  private TrustChain chain(final Map<String, Map<String, Object>> leafMetadata, final @Nullable Statement fromIm,
      final @Nullable Statement fromTa) throws Exception {
    final EntityConfigurationBuilder leaf = new EntityConfigurationBuilder(LEAF).jwks(this.keys.getJwkSet())
        .clockSettings(CLOCK).authorityHints(List.of(fromTa != null ? IM : TA));
    leafMetadata.forEach((type, parameters) -> leaf.metadata(new EntityType(type), parameters));
    final EntityConfigurationJwt ta = this.signer.sign(new EntityConfigurationBuilder(TA)
        .jwks(this.keys.getJwkSet()).clockSettings(CLOCK).build());
    if (fromTa == null) {
      return new TrustChain(this.signer.sign(leaf.build()), List.of(this.statement(TA, LEAF, fromIm)), ta);
    }
    return new TrustChain(this.signer.sign(leaf.build()),
        List.of(this.statement(IM, LEAF, fromIm), this.statement(TA, IM, fromTa)), ta);
  }

  private SubordinateStatementJwt statement(final EntityID issuer, final EntityID subject,
      final @Nullable Statement content) throws Exception {
    final SubordinateStatementBuilder builder =
        new SubordinateStatementBuilder(issuer, subject, this.keys.getJwkSet()).clockSettings(CLOCK);
    if (content != null) {
      content.metadata.forEach((type, parameters) -> builder.metadata(new EntityType(type), parameters));
      content.policies.forEach((type, policy) -> builder.metadataPolicy(new EntityType(type), policy));
      builder.metadataPolicyCrit(content.crit).constraints(content.constraints);
    }
    return this.signer.sign(builder.build());
  }

  private static CredentialFederationEntityKeys keys() {
    try {
      final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"));
      final PkiCredential credential = new BasicCredential(generator.generateKeyPair());
      credential.getMetadata().setKeyId("key-1");
      return new CredentialFederationEntityKeys(
          new PkiCredentialCollection(List.of(credential), Clock.fixed(NOW, ZoneOffset.UTC)));
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * The content of a Subordinate Statement.
   */
  private static final class Statement {

    private final Map<String, Map<String, Object>> metadata = new LinkedHashMap<>();

    private final Map<String, Map<String, Object>> policies = new LinkedHashMap<>();

    private @Nullable List<String> crit;

    private @Nullable TrustChainConstraints constraints;

    Statement metadata(final String type, final Map<String, Object> parameters) {
      this.metadata.put(type, parameters);
      return this;
    }

    Statement rpPolicy(final Map<String, Object> policy) {
      this.policies.put(RP, policy);
      return this;
    }

    Statement crit(final List<String> crit) {
      this.crit = crit;
      return this;
    }

    Statement constraints(final TrustChainConstraints constraints) {
      this.constraints = constraints;
      return this;
    }
  }

}
