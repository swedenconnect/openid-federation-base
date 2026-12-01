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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.LibraryVersion;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.Objects;

/**
 * The metadata of a cache entry.
 * <p>
 * An entry holds a value, the last error, or both. {@code lastFetched} is set if and only if the entry has a value.
 * A value may have no expiration time, for example a trust mark without {@code exp}, and is then valid until it is
 * replaced. The entry expires at the later of the expiration time of the value and the time when a new fetch may be
 * made after the last error, see {@link #expirationTime()}.
 * </p>
 *
 * @param valueExpirationTime the time when the value expires, or {@code null} if the entry has no value or the value
 *     does not expire
 * @param lastFetched the time of the last successful fetch, or {@code null} if the entry has no value
 * @param lastError the last failed fetch, or {@code null}
 * @author Martin Lindström
 */
public record CacheEntryMetadata(@Nullable Instant valueExpirationTime, @Nullable Instant lastFetched,
    @Nullable LastError lastError) implements Serializable {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /**
   * A failed fetch.
   *
   * @param error the error
   * @param time the time of the failed fetch
   * @param retryAfter the time before which no new fetch is made
   */
  public record LastError(@NonNull FetchError error, @NonNull Instant time, @NonNull Instant retryAfter)
      implements Serializable {

    @Serial
    private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

    /**
     * Constructor.
     *
     * @param error the error
     * @param time the time of the failed fetch
     * @param retryAfter the time before which no new fetch is made
     */
    public LastError {
      Objects.requireNonNull(error, "error must not be null");
      Objects.requireNonNull(time, "time must not be null");
      Objects.requireNonNull(retryAfter, "retryAfter must not be null");
    }
  }

  /**
   * Constructor.
   *
   * @param valueExpirationTime the time when the value expires, or {@code null} if the entry has no value or the
   *     value does not expire
   * @param lastFetched the time of the last successful fetch, or {@code null} if the entry has no value
   * @param lastError the last failed fetch, or {@code null}
   * @throws IllegalArgumentException if {@code valueExpirationTime} is set without {@code lastFetched}, or if neither
   *     a value nor a last error is given
   */
  public CacheEntryMetadata {
    if (valueExpirationTime != null && lastFetched == null) {
      throw new IllegalArgumentException("valueExpirationTime requires lastFetched");
    }
    if (lastFetched == null && lastError == null) {
      throw new IllegalArgumentException("An entry must have a value or a last error");
    }
  }

  /**
   * Creates the metadata for a value that was just fetched.
   *
   * @param valueExpirationTime the time when the value expires, or {@code null} if it does not expire
   * @param lastFetched the time of the fetch
   * @return the metadata
   */
  public static @NonNull CacheEntryMetadata fetched(final @Nullable Instant valueExpirationTime,
      final @NonNull Instant lastFetched) {
    return new CacheEntryMetadata(valueExpirationTime,
        Objects.requireNonNull(lastFetched, "lastFetched must not be null"), null);
  }

  /**
   * Creates the metadata for an entry that has no value, only the last error.
   *
   * @param lastError the failed fetch
   * @return the metadata
   */
  public static @NonNull CacheEntryMetadata failed(final @NonNull LastError lastError) {
    return new CacheEntryMetadata(null, null, Objects.requireNonNull(lastError, "lastError must not be null"));
  }

  /**
   * Gives a copy of this metadata with the last error set.
   *
   * @param lastError the failed fetch
   * @return the new metadata
   */
  public @NonNull CacheEntryMetadata withLastError(final @NonNull LastError lastError) {
    return new CacheEntryMetadata(this.valueExpirationTime, this.lastFetched,
        Objects.requireNonNull(lastError, "lastError must not be null"));
  }

  /**
   * Tells whether the entry has a value.
   *
   * @return whether the entry has a value
   */
  public boolean hasValue() {
    return this.lastFetched != null;
  }

  /**
   * Gives the time when the entry expires: the later of the expiration time of the value and the time when a new
   * fetch may be made after the last error. A store that supports time to live uses this time for the key, and keeps
   * an entry without expiration time without a time to live.
   *
   * @return the expiration time of the entry, or {@code null} if it has a value that does not expire
   */
  public @Nullable Instant expirationTime() {
    if (this.hasValue() && this.valueExpirationTime == null) {
      return null;
    }
    if (this.lastError == null) {
      return this.valueExpirationTime;
    }
    if (this.valueExpirationTime == null) {
      return this.lastError.retryAfter();
    }
    return this.valueExpirationTime.isAfter(this.lastError.retryAfter())
        ? this.valueExpirationTime
        : this.lastError.retryAfter();
  }

  /**
   * Tells whether the entry has expired. No clock skew is added.
   *
   * @param now the current time
   * @return {@code true} if the entry has expired
   */
  public boolean isExpired(final @NonNull Instant now) {
    final Instant expirationTime = this.expirationTime();
    return expirationTime != null && !now.isBefore(expirationTime);
  }

  /**
   * Tells whether the value has expired, or the entry has no value. No clock skew is added.
   *
   * @param now the current time
   * @return {@code true} if there is no valid value
   */
  public boolean isValueExpired(final @NonNull Instant now) {
    if (!this.hasValue()) {
      return true;
    }
    return this.valueExpirationTime != null && !now.isBefore(this.valueExpirationTime);
  }

  /**
   * Tells whether a new fetch must wait, since the last fetch failed and its retry time has not passed.
   *
   * @param now the current time
   * @return {@code true} if no new fetch may be made yet
   */
  public boolean isWaitingToRetry(final @NonNull Instant now) {
    return this.lastError != null && now.isBefore(this.lastError.retryAfter());
  }

}
