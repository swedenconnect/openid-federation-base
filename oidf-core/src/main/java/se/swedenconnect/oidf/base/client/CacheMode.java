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

/**
 * How a {@link FederationClient} uses its cache for a call. Each endpoint has a default mode, and
 * {@link FederationClient#withCacheMode(CacheMode)} gives a client where all calls use another mode.
 * <p>
 * When a fetch fails in a mode that uses the cache, the error is recorded in the cache entry with a retry time, and
 * "use cache" makes no new fetch for that entry until the retry time has passed.
 * </p>
 *
 * @author Martin Lindström
 */
public enum CacheMode {

  /**
   * Returns a valid cached value. When the value is due for refresh, it is fetched again; if that fetch fails, the
   * cached value is returned. Without a valid value, the call fails with the recorded error while its retry time has
   * not passed, and otherwise fetches.
   */
  USE_CACHE,

  /**
   * Always fetches and updates the cache. A failed fetch fails the call.
   */
  REFRESH,

  /**
   * Always fetches and updates the cache. If the fetch fails, a valid cached value is returned; without one, the call
   * fails.
   */
  REFRESH_WITH_FALLBACK,

  /**
   * Fetches without reading or writing the cache.
   */
  NO_CACHE

}
