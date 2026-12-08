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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationFetchException;

import java.net.URI;
import java.util.Map;

/**
 * Fetches metadata published as a JSON document outside the federation, for example the discovery document of an
 * OpenID Provider at {@code /.well-known/openid-configuration}. The federation clients of the library implement it, so
 * that the metadata is fetched and cached the same way as federation data.
 * <p>
 * The fetched metadata is not checked beyond being a JSON object. The caller checks that it belongs to the entity, for
 * example by its {@code issuer}.
 * </p>
 *
 * @author Martin Lindström
 */
public interface MetadataFetcher {

  /**
   * Fetches the metadata at a URL.
   *
   * @param uri the URL
   * @param cacheMode the cache mode of the call, or {@code null} for the default of the fetcher
   * @return the metadata, which must not be modified
   * @throws FederationFetchException if the metadata cannot be fetched, or the response is not a JSON object
   */
  @NonNull Map<String, Object> metadata(final @NonNull URI uri, final @Nullable CacheMode cacheMode)
      throws FederationFetchException;

  /**
   * Fetches the metadata at a URL, with the default cache mode.
   *
   * @param uri the URL
   * @return the metadata, which must not be modified
   * @throws FederationFetchException if the metadata cannot be fetched, or the response is not a JSON object
   */
  default @NonNull Map<String, Object> metadata(final @NonNull URI uri) throws FederationFetchException {
    return this.metadata(uri, null);
  }

}
