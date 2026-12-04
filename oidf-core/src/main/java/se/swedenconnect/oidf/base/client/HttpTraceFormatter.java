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

import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.util.JSONArrayUtils;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jose.util.JSONStringUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Formats requests and responses of the federation client for TRACE logging: a JWT is shown with its header and
 * payload decoded, and JSON is pretty-printed. The signature of a JWT is left out.
 *
 * @author Martin Lindström
 */
final class HttpTraceFormatter {

  /** A compact JWS: three base64url parts separated by dots. */
  private static final Pattern COMPACT_JWS = Pattern.compile("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*");

  /** The indentation of one level. */
  private static final String INDENT = "  ";

  /**
   * Hidden constructor.
   */
  private HttpTraceFormatter() {
  }

  /**
   * Formats a body: a JWT decoded, JSON pretty-printed, and anything else as it is.
   *
   * @param body the body, or {@code null}
   * @return the formatted body
   */
  static @NonNull String formatBody(final @Nullable String body) {
    if (body == null || body.isBlank()) {
      return "(empty)";
    }
    final String value = body.strip();
    final String jwt = formatJwt(value);
    if (jwt != null) {
      return jwt;
    }
    try {
      if (value.startsWith("{")) {
        return toPrettyJson(JSONObjectUtils.parse(value), "");
      }
      if (value.startsWith("[")) {
        return toPrettyJson(JSONArrayUtils.parse(value), "");
      }
    }
    catch (final ParseException e) {
      // Not JSON, shown as it is
    }
    return value;
  }

  /**
   * Formats form parameters encoded as {@code application/x-www-form-urlencoded}, one parameter per line, with JWT
   * values decoded.
   *
   * @param encodedForm the encoded form
   * @return the formatted parameters
   */
  static @NonNull String formatForm(final @NonNull String encodedForm) {
    if (encodedForm.isEmpty()) {
      return "(no parameters)";
    }
    final StringBuilder sb = new StringBuilder();
    for (final String pair : encodedForm.split("&")) {
      final int index = pair.indexOf('=');
      final String name = URLDecoder.decode(index < 0 ? pair : pair.substring(0, index), StandardCharsets.UTF_8);
      final String value = index < 0 ? "" : URLDecoder.decode(pair.substring(index + 1), StandardCharsets.UTF_8);
      if (!sb.isEmpty()) {
        sb.append('\n');
      }
      final String jwt = formatJwt(value);
      sb.append(name).append(" = ").append(jwt != null ? jwt : value);
    }
    return sb.toString();
  }

  /**
   * Formats a value as a decoded JWT, if it is one.
   *
   * @param value the value
   * @return the header and payload, or {@code null} if the value is not a JWT
   */
  private static @Nullable String formatJwt(final @NonNull String value) {
    if (!COMPACT_JWS.matcher(value).matches()) {
      return null;
    }
    try {
      final JWSObject jws = JWSObject.parse(value);
      final Map<String, Object> payload = jws.getPayload().toJSONObject();
      return "JWT header: " + toPrettyJson(jws.getHeader().toJSONObject(), "") + "\nJWT payload: "
          + (payload != null ? toPrettyJson(payload, "") : jws.getPayload().toString());
    }
    catch (final ParseException e) {
      return null;
    }
  }

  /**
   * Writes a JSON value with indentation.
   *
   * @param value the value: a map, a list, a string, a number, a boolean or {@code null}
   * @param indent the indentation of the current level
   * @return the JSON text
   */
  private static @NonNull String toPrettyJson(final @Nullable Object value, final @NonNull String indent) {
    if (value instanceof final Map<?, ?> map) {
      if (map.isEmpty()) {
        return "{}";
      }
      final StringBuilder sb = new StringBuilder("{\n");
      final Iterator<? extends Map.Entry<?, ?>> entries = map.entrySet().iterator();
      while (entries.hasNext()) {
        final Map.Entry<?, ?> entry = entries.next();
        sb.append(indent).append(INDENT).append(JSONStringUtils.toJSONString(String.valueOf(entry.getKey())))
            .append(": ").append(toPrettyJson(entry.getValue(), indent + INDENT))
            .append(entries.hasNext() ? ",\n" : "\n");
      }
      return sb.append(indent).append('}').toString();
    }
    if (value instanceof final List<?> list) {
      if (list.isEmpty()) {
        return "[]";
      }
      final StringBuilder sb = new StringBuilder("[\n");
      for (int i = 0; i < list.size(); i++) {
        sb.append(indent).append(INDENT).append(toPrettyJson(list.get(i), indent + INDENT))
            .append(i < list.size() - 1 ? ",\n" : "\n");
      }
      return sb.append(indent).append(']').toString();
    }
    if (value instanceof final String string) {
      return JSONStringUtils.toJSONString(string);
    }
    return String.valueOf(value);
  }

}
