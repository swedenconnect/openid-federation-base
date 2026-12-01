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

import com.nimbusds.jose.util.JSONObjectUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.LibraryVersion;

import java.io.Serial;
import java.io.Serializable;
import java.text.ParseException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * An entry in a {@link CacheStore}: a value with its metadata. The value is a compact JWT, or JSON for listings. An
 * entry has no value if the last fetch failed and there was no valid value to keep.
 * <p>
 * Stores that only hold strings use {@link #serialize()} and {@link #parse(String)}. The entry is written as a JSON
 * object, with times in seconds since the epoch.
 * </p>
 * <p>
 * {@link FederationFetchCache} keeps the parsed value in the entry, so a store that returns the same entry object on
 * each read, such as {@link InMemoryCacheStore}, saves parsing the value again. The parsed value is not part of
 * {@link #equals(Object)} and is not serialized, neither by {@link #serialize()} nor by Java serialization.
 * </p>
 *
 * @author Martin Lindström
 */
public final class CacheEntry implements Serializable {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /** The JSON member for the value. */
  private static final String VALUE = "value";

  /** The JSON member for the expiration time of the value. */
  private static final String VALUE_EXPIRATION_TIME = "exp";

  /** The JSON member for the time of the last successful fetch. */
  private static final String LAST_FETCHED = "last_fetched";

  /** The JSON member for the last error. */
  private static final String LAST_ERROR = "last_error";

  /** The JSON member for the error type, within the last error. */
  private static final String ERROR_TYPE = "type";

  /** The JSON member for the HTTP status, within the last error. */
  private static final String ERROR_HTTP_STATUS = "http_status";

  /** The JSON member for the error code of an error response, within the last error. */
  private static final String ERROR_CODE = "error_code";

  /** The JSON member for the error message, within the last error. */
  private static final String ERROR_MESSAGE = "message";

  /** The JSON member for the error time, within the last error. */
  private static final String ERROR_TIME = "time";

  /** The JSON member for the time before which no new fetch is made, within the last error. */
  private static final String ERROR_RETRY_AFTER = "retry_after";

  /** The cached value. */
  private final @Nullable String value;

  /** The metadata. */
  private final @NonNull CacheEntryMetadata metadata;

  /** The parsed value, set by {@link FederationFetchCache}. */
  private transient volatile @Nullable ParsedValue parsedValue;

  /**
   * A parsed value and the parser that produced it.
   *
   * @param parser the parser
   * @param value the parsed value
   */
  private record ParsedValue(@NonNull Object parser, @NonNull Object value) {
  }

  /**
   * Constructor.
   *
   * @param value the cached value, or {@code null} if the entry has no value
   * @param metadata the metadata
   * @throws IllegalArgumentException if the metadata does not match whether there is a value
   */
  public CacheEntry(final @Nullable String value, final @NonNull CacheEntryMetadata metadata) {
    this.value = value;
    this.metadata = Objects.requireNonNull(metadata, "metadata must not be null");
    if ((value == null) == metadata.hasValue()) {
      throw new IllegalArgumentException("lastFetched must be set if and only if there is a value");
    }
  }

  /**
   * Gives the cached value.
   *
   * @return the value, or {@code null} if the entry has no value
   */
  public @Nullable String value() {
    return this.value;
  }

  /**
   * Gives the metadata.
   *
   * @return the metadata
   */
  public @NonNull CacheEntryMetadata metadata() {
    return this.metadata;
  }

  /**
   * Gives a copy of this entry with other metadata. The parsed value, if any, is kept.
   *
   * @param metadata the new metadata
   * @return the new entry
   * @throws IllegalArgumentException if the metadata does not match whether there is a value
   */
  public @NonNull CacheEntry withMetadata(final @NonNull CacheEntryMetadata metadata) {
    final CacheEntry entry = new CacheEntry(this.value, metadata);
    entry.parsedValue = this.parsedValue;
    return entry;
  }

  /**
   * Gives a copy of this entry with a new last error. If the value is still valid at the time of the error, the value,
   * its parsed value and the rest of the metadata are kept. Otherwise the copy holds only the error.
   *
   * @param lastError the failed fetch
   * @return the new entry
   */
  public @NonNull CacheEntry withLastError(final CacheEntryMetadata.@NonNull LastError lastError) {
    Objects.requireNonNull(lastError, "lastError must not be null");
    if (this.metadata.isValueExpired(lastError.time())) {
      return new CacheEntry(null, CacheEntryMetadata.failed(lastError));
    }
    return this.withMetadata(this.metadata.withLastError(lastError));
  }

  /**
   * Gives the parsed value, if it was parsed with the given parser.
   *
   * @param parser the parser
   * @return the parsed value, or {@code null}
   */
  @Nullable Object getParsedValue(final @NonNull Object parser) {
    final ParsedValue parsed = this.parsedValue;
    return parsed != null && parsed.parser() == parser ? parsed.value() : null;
  }

  /**
   * Keeps a parsed value.
   *
   * @param parser the parser that produced the value
   * @param value the parsed value
   */
  void setParsedValue(final @NonNull Object parser, final @NonNull Object value) {
    this.parsedValue = new ParsedValue(parser, value);
  }

  /**
   * Writes the entry to a string. Times are written in whole seconds.
   *
   * @return the entry as a JSON object
   */
  public @NonNull String serialize() {
    final Map<String, Object> json = new LinkedHashMap<>();
    if (this.value != null) {
      json.put(VALUE, this.value);
      if (this.metadata.valueExpirationTime() != null) {
        json.put(VALUE_EXPIRATION_TIME, this.metadata.valueExpirationTime().getEpochSecond());
      }
      json.put(LAST_FETCHED, Objects.requireNonNull(this.metadata.lastFetched()).getEpochSecond());
    }
    final CacheEntryMetadata.LastError lastError = this.metadata.lastError();
    if (lastError != null) {
      json.put(LAST_ERROR, toJson(lastError));
    }
    return JSONObjectUtils.toJSONString(json);
  }

  /**
   * Writes the last failed fetch as a JSON object.
   *
   * @param lastError the last error
   * @return the JSON object
   */
  private static @NonNull Map<String, Object> toJson(final CacheEntryMetadata.@NonNull LastError lastError) {
    final FetchError error = lastError.error();
    final Map<String, Object> errorJson = new LinkedHashMap<>();
    errorJson.put(ERROR_TYPE, error.type().name());
    if (error.httpStatus() != null) {
      errorJson.put(ERROR_HTTP_STATUS, error.httpStatus());
    }
    if (error.errorCode() != null) {
      errorJson.put(ERROR_CODE, error.errorCode());
    }
    errorJson.put(ERROR_MESSAGE, error.message());
    errorJson.put(ERROR_TIME, lastError.time().getEpochSecond());
    errorJson.put(ERROR_RETRY_AFTER, lastError.retryAfter().getEpochSecond());
    return errorJson;
  }

  /**
   * Reads an entry written by {@link #serialize()}.
   *
   * @param serialized the serialized entry
   * @return the entry
   * @throws ParseException if the string is not a serialized entry
   */
  public static @NonNull CacheEntry parse(final @NonNull String serialized) throws ParseException {
    final Map<String, Object> json = JSONObjectUtils.parse(serialized);
    final String value = JSONObjectUtils.getString(json, VALUE);
    final Map<String, Object> errorJson = JSONObjectUtils.getJSONObject(json, LAST_ERROR);
    final CacheEntryMetadata.LastError lastError = errorJson == null ? null : parseLastError(errorJson);
    try {
      if (value == null) {
        return new CacheEntry(null, new CacheEntryMetadata(null, null, lastError));
      }
      return new CacheEntry(value, new CacheEntryMetadata(
          json.containsKey(VALUE_EXPIRATION_TIME)
              ? Instant.ofEpochSecond(JSONObjectUtils.getLong(json, VALUE_EXPIRATION_TIME))
              : null,
          Instant.ofEpochSecond(JSONObjectUtils.getLong(json, LAST_FETCHED)),
          lastError));
    }
    catch (final IllegalArgumentException e) {
      throw new ParseException("Invalid cache entry: " + e.getMessage(), 0);
    }
  }

  /**
   * Reads the last failed fetch.
   *
   * @param json the JSON object for the last error
   * @return the last error
   * @throws ParseException if the JSON object is not a valid last error
   */
  private static CacheEntryMetadata.@NonNull LastError parseLastError(final @NonNull Map<String, Object> json)
      throws ParseException {
    final String type = JSONObjectUtils.getString(json, ERROR_TYPE);
    final String message = JSONObjectUtils.getString(json, ERROR_MESSAGE);
    if (type == null || message == null) {
      throw new ParseException("Missing %s or %s in %s".formatted(ERROR_TYPE, ERROR_MESSAGE, LAST_ERROR), 0);
    }
    final Integer httpStatus = json.get(ERROR_HTTP_STATUS) == null
        ? null
        : JSONObjectUtils.getInt(json, ERROR_HTTP_STATUS);
    final FetchError error;
    try {
      error = new FetchError(FetchError.Type.valueOf(type), httpStatus, JSONObjectUtils.getString(json, ERROR_CODE),
          message);
    }
    catch (final IllegalArgumentException e) {
      throw new ParseException("Invalid %s: %s".formatted(LAST_ERROR, e.getMessage()), 0);
    }
    return new CacheEntryMetadata.LastError(error, Instant.ofEpochSecond(JSONObjectUtils.getLong(json, ERROR_TIME)),
        Instant.ofEpochSecond(JSONObjectUtils.getLong(json, ERROR_RETRY_AFTER)));
  }

  /**
   * Tells whether another entry has the same value and metadata. The parsed value is not compared.
   */
  @Override
  public boolean equals(final @Nullable Object other) {
    return other instanceof final CacheEntry entry
        && Objects.equals(this.value, entry.value) && this.metadata.equals(entry.metadata);
  }

  /** {@inheritDoc} */
  @Override
  public int hashCode() {
    return Objects.hash(this.value, this.metadata);
  }

  /**
   * Gives the entry for logging, without the value.
   */
  @Override
  public @NonNull String toString() {
    return "CacheEntry[hasValue=%s, metadata=%s]".formatted(this.value != null, this.metadata);
  }

}
