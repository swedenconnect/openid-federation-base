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
package se.swedenconnect.oidf.base.cache;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import se.swedenconnect.oidf.base.FetchError;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.text.ParseException;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link CacheEntry} and {@link CacheEntryMetadata}.
 *
 * @author Martin Lindström
 */
class CacheEntryTest {

  private static final Instant NOW = Instant.parse("2026-11-19T12:00:00Z");

  private static final CacheEntryMetadata.LastError LAST_ERROR = new CacheEntryMetadata.LastError(
      FetchError.httpStatus(503, "Unavailable"), NOW.plusSeconds(60), NOW.plusSeconds(90));

  @Test
  void serializeAndParse() throws Exception {
    final CacheEntry entry = new CacheEntry("eyJ.a.b", CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW));
    final String serialized = entry.serialize();
    assertThat(serialized).isEqualTo(
        "{\"value\":\"eyJ.a.b\",\"exp\":%d,\"last_fetched\":%d}".formatted(NOW.getEpochSecond() + 3600,
            NOW.getEpochSecond()));
    assertThat(CacheEntry.parse(serialized)).isEqualTo(entry);
  }

  @Test
  void serializeAndParseWithLastError() throws Exception {
    final CacheEntry entry =
        new CacheEntry("[]", CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW).withLastError(LAST_ERROR));
    assertThat(entry.serialize()).endsWith(
        ",\"last_error\":{\"type\":\"HTTP_STATUS\",\"http_status\":503,\"message\":\"Unavailable\",\"time\":%d,"
            .formatted(NOW.getEpochSecond() + 60)
            + "\"retry_after\":%d}}".formatted(NOW.getEpochSecond() + 90));
    assertThat(CacheEntry.parse(entry.serialize())).isEqualTo(entry);

    final CacheEntry timeout = new CacheEntry("[]", CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW)
        .withLastError(new CacheEntryMetadata.LastError(FetchError.timeout("Timed out"), NOW, NOW.plusSeconds(30))));
    assertThat(timeout.serialize()).doesNotContain("http_status", "error_code");
    assertThat(CacheEntry.parse(timeout.serialize())).isEqualTo(timeout);

    final CacheEntry withCode = new CacheEntry(null, CacheEntryMetadata.failed(new CacheEntryMetadata.LastError(
        FetchError.httpStatus(400, "unsupported_parameter", "Unsupported"), NOW, NOW.plusSeconds(30))));
    assertThat(withCode.serialize()).contains("\"http_status\":400,\"error_code\":\"unsupported_parameter\"");
    assertThat(CacheEntry.parse(withCode.serialize())).isEqualTo(withCode);
  }

  @Test
  void serializeAndParseWithoutValue() throws Exception {
    final CacheEntry entry = new CacheEntry(null, CacheEntryMetadata.failed(LAST_ERROR));
    assertThat(entry.serialize()).startsWith("{\"last_error\":");
    assertThat(CacheEntry.parse(entry.serialize())).isEqualTo(entry);
  }

  @Test
  void serializeAndParseWithoutExpiration() throws Exception {
    final CacheEntry entry = new CacheEntry("eyJ.a.b", CacheEntryMetadata.fetched(null, NOW));
    assertThat(entry.serialize())
        .isEqualTo("{\"value\":\"eyJ.a.b\",\"last_fetched\":%d}".formatted(NOW.getEpochSecond()));
    assertThat(CacheEntry.parse(entry.serialize())).isEqualTo(entry);
  }

  @Test
  void valueWithoutExpiration() {
    final CacheEntryMetadata metadata = CacheEntryMetadata.fetched(null, NOW);
    assertThat(metadata.hasValue()).isTrue();
    assertThat(metadata.expirationTime()).isNull();
    assertThat(metadata.isExpired(NOW.plusSeconds(1_000_000))).isFalse();
    assertThat(metadata.isValueExpired(NOW.plusSeconds(1_000_000))).isFalse();

    final CacheEntryMetadata withError = metadata.withLastError(LAST_ERROR);
    assertThat(withError.expirationTime()).isNull();
    assertThat(withError.isWaitingToRetry(NOW.plusSeconds(89))).isTrue();
    assertThat(new CacheEntry("v", withError).withLastError(LAST_ERROR).value()).isEqualTo("v");
  }

  @Test
  void serializeUsesWholeSeconds() throws Exception {
    final CacheEntry entry =
        new CacheEntry("v", CacheEntryMetadata.fetched(NOW.plusMillis(1500), NOW.plusMillis(999)));
    final CacheEntryMetadata parsed = CacheEntry.parse(entry.serialize()).metadata();
    assertThat(parsed.valueExpirationTime()).isEqualTo(NOW.plusSeconds(1));
    assertThat(parsed.lastFetched()).isEqualTo(NOW);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "not json",
      "[]",
      "{}",
      "{\"exp\":1,\"last_fetched\":1}",
      "{\"value\":1,\"exp\":1,\"last_fetched\":1}",
      "{\"value\":\"v\",\"exp\":1}",
      "{\"value\":\"v\",\"exp\":\"x\",\"last_fetched\":1}",
      "{\"value\":\"v\",\"exp\":1,\"last_fetched\":1,\"last_error\":\"x\"}",
      "{\"last_error\":{\"type\":\"TIMEOUT\",\"time\":1,\"retry_after\":2}}",
      "{\"last_error\":{\"type\":\"TIMEOUT\",\"message\":\"m\",\"retry_after\":2}}",
      "{\"last_error\":{\"type\":\"TIMEOUT\",\"message\":\"m\",\"time\":1}}",
      "{\"last_error\":{\"type\":\"X\",\"message\":\"m\",\"time\":1,\"retry_after\":2}}",
      "{\"last_error\":{\"type\":\"HTTP_STATUS\",\"message\":\"m\",\"time\":1,\"retry_after\":2}}"
  })
  void parseFailsForInvalidEntry(final String serialized) {
    assertThatThrownBy(() -> CacheEntry.parse(serialized)).isInstanceOf(ParseException.class);
  }

  @Test
  void metadataMustMatchValue() {
    assertThatThrownBy(() -> new CacheEntry("v", CacheEntryMetadata.failed(LAST_ERROR)))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new CacheEntry(null, CacheEntryMetadata.fetched(NOW, NOW)))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new CacheEntryMetadata(NOW, null, LAST_ERROR))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new CacheEntryMetadata(null, null, null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void javaSerialization() throws Exception {
    final CacheEntry entry =
        new CacheEntry("v", CacheEntryMetadata.fetched(NOW.plusSeconds(60), NOW).withLastError(LAST_ERROR));
    final Object parser = new Object();
    entry.setParsedValue(parser, "parsed");

    final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (final ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(entry);
    }
    final CacheEntry read;
    try (final ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      read = (CacheEntry) in.readObject();
    }
    assertThat(read).isEqualTo(entry);
    assertThat(read.metadata().lastError()).isEqualTo(LAST_ERROR);
    assertThat(read.getParsedValue(parser)).isNull();
  }

  @Test
  void withMetadataKeepsParsedValue() {
    final CacheEntry entry = new CacheEntry("v", CacheEntryMetadata.fetched(NOW.plusSeconds(60), NOW));
    final Object parser = new Object();
    entry.setParsedValue(parser, "parsed");
    final CacheEntry copy = entry.withMetadata(entry.metadata().withLastError(LAST_ERROR));
    assertThat(copy.getParsedValue(parser)).isEqualTo("parsed");
    assertThat(copy.getParsedValue(new Object())).isNull();
    assertThat(copy).isNotEqualTo(entry);
    assertThat(new CacheEntry("v", entry.metadata())).isEqualTo(entry).hasSameHashCodeAs(entry);
  }

  @Test
  void withLastError() {
    final CacheEntry entry = new CacheEntry("v", CacheEntryMetadata.fetched(NOW.plusSeconds(61), NOW));
    final Object parser = new Object();
    entry.setParsedValue(parser, "parsed");
    final CacheEntry kept = entry.withLastError(LAST_ERROR);
    assertThat(kept).isEqualTo(new CacheEntry("v", entry.metadata().withLastError(LAST_ERROR)));
    assertThat(kept.getParsedValue(parser)).isEqualTo("parsed");

    final CacheEntry expired = new CacheEntry("v", CacheEntryMetadata.fetched(NOW.plusSeconds(60), NOW));
    assertThat(expired.withLastError(LAST_ERROR))
        .isEqualTo(new CacheEntry(null, CacheEntryMetadata.failed(LAST_ERROR)));

    final CacheEntry errorOnly = new CacheEntry(null, CacheEntryMetadata.failed(LAST_ERROR));
    final CacheEntryMetadata.LastError next =
        new CacheEntryMetadata.LastError(FetchError.timeout("Timed out"), NOW.plusSeconds(90), NOW.plusSeconds(120));
    assertThat(errorOnly.withLastError(next)).isEqualTo(new CacheEntry(null, CacheEntryMetadata.failed(next)));
  }

  @Test
  void expiry() {
    final CacheEntryMetadata metadata = CacheEntryMetadata.fetched(NOW, NOW.minusSeconds(60));
    assertThat(metadata.expirationTime()).isEqualTo(NOW);
    assertThat(metadata.isExpired(NOW.minusMillis(1))).isFalse();
    assertThat(metadata.isExpired(NOW)).isTrue();
    assertThat(metadata.isValueExpired(NOW.minusMillis(1))).isFalse();
    assertThat(metadata.isValueExpired(NOW)).isTrue();
    assertThat(metadata.isWaitingToRetry(NOW.minusSeconds(1))).isFalse();
  }

  @Test
  void expiryWithLastError() {
    final CacheEntryMetadata longValue =
        CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW).withLastError(LAST_ERROR);
    assertThat(longValue.expirationTime()).isEqualTo(NOW.plusSeconds(3600));
    assertThat(longValue.isWaitingToRetry(NOW.plusSeconds(89))).isTrue();
    assertThat(longValue.isWaitingToRetry(NOW.plusSeconds(90))).isFalse();

    final CacheEntryMetadata shortValue =
        CacheEntryMetadata.fetched(NOW.plusSeconds(70), NOW).withLastError(LAST_ERROR);
    assertThat(shortValue.expirationTime()).isEqualTo(NOW.plusSeconds(90));
    assertThat(shortValue.isValueExpired(NOW.plusSeconds(70))).isTrue();
    assertThat(shortValue.isExpired(NOW.plusSeconds(70))).isFalse();

    final CacheEntryMetadata noValue = CacheEntryMetadata.failed(LAST_ERROR);
    assertThat(noValue.expirationTime()).isEqualTo(NOW.plusSeconds(90));
    assertThat(noValue.isValueExpired(NOW)).isTrue();
    assertThat(noValue.isExpired(NOW.plusSeconds(89))).isFalse();
    assertThat(noValue.isExpired(NOW.plusSeconds(90))).isTrue();
  }

}
