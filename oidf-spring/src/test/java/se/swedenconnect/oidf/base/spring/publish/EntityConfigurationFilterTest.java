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
package se.swedenconnect.oidf.base.spring.publish;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import se.swedenconnect.oidf.base.publish.EntityConfigurationTemplate;
import se.swedenconnect.oidf.base.keys.CredentialFederationEntityKeys;
import se.swedenconnect.oidf.base.model.EntityConfigurationJwt;
import se.swedenconnect.oidf.base.publish.EntityConfigurationEndpoint;
import se.swedenconnect.oidf.base.publish.EntityConfigurationProvider;
import se.swedenconnect.oidf.base.publish.EntityConfigurationResponse;
import se.swedenconnect.security.credential.BasicCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;

import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link EntityConfigurationFilter} and {@link EntityConfigurationResponseUtils}.
 *
 * @author Martin Lindström
 */
class EntityConfigurationFilterTest {

  private static final EntityID RP = new EntityID("https://example.com/app/rp");

  private final EntityConfigurationEndpoint endpoint = new EntityConfigurationEndpoint(List.of(provider()));

  private final EntityConfigurationFilter filter = new EntityConfigurationFilter(this.endpoint);

  @Test
  void servesEntityConfiguration() throws Exception {
    final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/app/rp/.well-known/openid-federation");
    request.setContextPath("/app");
    final MockHttpServletResponse response = new MockHttpServletResponse();
    final MockFilterChain chain = new MockFilterChain();
    this.filter.doFilter(request, response, chain);

    assertThat(chain.getRequest()).isNull();
    assertThat(response.getStatus()).isEqualTo(200);
    assertThat(response.getContentType()).isEqualTo("application/entity-statement+jwt");
    assertThat(response.getHeader("Cache-Control")).startsWith("max-age=");
    assertThat(EntityConfigurationJwt.parse(response.getContentAsString()).getSubject()).isEqualTo(RP);
  }

  @Test
  void otherRequestsArePassedOn() throws Exception {
    final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/app/other");
    final MockHttpServletResponse response = new MockHttpServletResponse();
    final MockFilterChain chain = new MockFilterChain();
    this.filter.doFilter(request, response, chain);
    assertThat(chain.getRequest()).isSameAs(request);
  }

  @Test
  void methodNotAllowed() throws Exception {
    final MockHttpServletRequest request = new MockHttpServletRequest("POST", "/app/rp/.well-known/openid-federation");
    final MockHttpServletResponse response = new MockHttpServletResponse();
    this.filter.doFilter(request, response, new MockFilterChain());
    assertThat(response.getStatus()).isEqualTo(405);
    assertThat(response.getHeader("Allow")).isEqualTo("GET, HEAD");
    assertThat(response.getContentAsByteArray()).isEmpty();
  }

  @Test
  void failureOfTheEndpointGivesServerError() throws Exception {
    final EntityConfigurationEndpoint failing = Mockito.mock(EntityConfigurationEndpoint.class);
    Mockito.when(failing.handle(Mockito.anyString(), Mockito.anyString()))
        .thenThrow(new IllegalStateException("broken"));
    final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/app/rp/.well-known/openid-federation");
    final MockHttpServletResponse response = new MockHttpServletResponse();
    final MockFilterChain chain = new MockFilterChain();
    new EntityConfigurationFilter(failing).doFilter(request, response, chain);

    assertThat(chain.getRequest()).isNull();
    assertThat(response.getStatus()).isEqualTo(500);
    assertThat(response.getContentType()).isEqualTo("application/json");
    assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
    assertThat(response.getContentAsString()).contains("\"error\":\"server_error\"");
  }

  @Test
  void responseEntity() throws Exception {
    final EntityConfigurationResponse result =
        Objects.requireNonNull(this.endpoint.handle("GET", "/app/rp/.well-known/openid-federation"));
    final ResponseEntity<String> entity = EntityConfigurationResponseUtils.toResponseEntity(result);
    assertThat(entity.getStatusCode()).isEqualTo(HttpStatus.OK);
    assertThat(entity.getHeaders().getContentType()).isEqualTo(MediaType.parseMediaType(
        "application/entity-statement+jwt"));
    assertThat(entity.getHeaders().getCacheControl()).startsWith("max-age=");
    assertThat(EntityConfigurationJwt.parse(Objects.requireNonNull(entity.getBody())).getSubject()).isEqualTo(RP);

    final ResponseEntity<String> notAllowed = EntityConfigurationResponseUtils.toResponseEntity(
        new EntityConfigurationResponse(405, null, Map.of("Allow", "GET, HEAD"), null));
    assertThat(notAllowed.getStatusCode()).isEqualTo(HttpStatus.METHOD_NOT_ALLOWED);
    assertThat(notAllowed.getHeaders().getFirst("Allow")).isEqualTo("GET, HEAD");
    assertThat(notAllowed.getHeaders().getContentType()).isNull();
    assertThat(notAllowed.getBody()).isNull();
  }

  private static EntityConfigurationProvider provider() {
    try {
      final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"));
      final BasicCredential credential = new BasicCredential(generator.generateKeyPair());
      credential.getMetadata().setKeyId("rp-1");
      return EntityConfigurationProvider.builder(
          new EntityConfigurationTemplate(RP, null, null, null, null, null, null, null),
          new CredentialFederationEntityKeys(new PkiCredentialCollection(List.of(credential)))).build();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

}
