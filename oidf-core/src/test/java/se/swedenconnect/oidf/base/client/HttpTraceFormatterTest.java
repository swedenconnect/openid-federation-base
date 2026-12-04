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
package se.swedenconnect.oidf.base.client;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link HttpTraceFormatter}.
 *
 * @author Martin Lindström
 */
class HttpTraceFormatterTest {

  @Test
  void jwtIsDecoded() throws Exception {
    final String jwt = jwt();
    final String formatted = HttpTraceFormatter.formatBody(jwt);
    assertThat(formatted)
        .startsWith("JWT header: {")
        .contains("\"alg\": \"ES256\"", "\"kid\": \"k1\"", "JWT payload: {", "\"iss\": \"https://op.example.com\"",
            "\"aud\": \"https://ta.example.com\"")
        .doesNotContain(jwt.substring(jwt.lastIndexOf('.') + 1));
  }

  @Test
  void jsonIsPrettyPrinted() {
    assertThat(HttpTraceFormatter.formatBody("{\"a\":1,\"b\":{\"c\":[true,null,\"x\\\"y\"]},\"d\":{},\"e\":[]}"))
        .isEqualTo("""
            {
              "a": 1,
              "b": {
                "c": [
                  true,
                  null,
                  "x\\"y"
                ]
              },
              "d": {},
              "e": []
            }""");
    assertThat(HttpTraceFormatter.formatBody("[\"https://rp.example.com\"]"))
        .isEqualTo("[\n  \"https://rp.example.com\"\n]");
  }

  @Test
  void otherBodies() {
    assertThat(HttpTraceFormatter.formatBody(null)).isEqualTo("(empty)");
    assertThat(HttpTraceFormatter.formatBody("  ")).isEqualTo("(empty)");
    assertThat(HttpTraceFormatter.formatBody("<html>error</html>")).isEqualTo("<html>error</html>");
    assertThat(HttpTraceFormatter.formatBody("{not json")).isEqualTo("{not json");
    assertThat(HttpTraceFormatter.formatBody("a.b.c")).isEqualTo("a.b.c");
  }

  @Test
  void formParameters() throws Exception {
    final String jwt = jwt();
    final String form = "sub=" + URLEncoder.encode("https://rp.example.com", StandardCharsets.UTF_8)
        + "&client_assertion=" + jwt + "&flag";
    assertThat(HttpTraceFormatter.formatForm(form))
        .startsWith("sub = https://rp.example.com\nclient_assertion = JWT header: {")
        .contains("\"iss\": \"https://op.example.com\"")
        .endsWith("\nflag = ");
    assertThat(HttpTraceFormatter.formatForm("")).isEqualTo("(no parameters)");
  }

  private static String jwt() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("k1").generate();
    final SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("k1").build(),
        new JWTClaimsSet.Builder().issuer("https://op.example.com").audience("https://ta.example.com").build());
    jwt.sign(new ECDSASigner(key));
    return jwt.serialize();
  }

}
