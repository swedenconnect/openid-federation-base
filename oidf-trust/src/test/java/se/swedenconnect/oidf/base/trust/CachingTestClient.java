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
package se.swedenconnect.oidf.base.trust;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import net.minidev.json.JSONArray;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FederationFetchException;
import se.swedenconnect.oidf.base.cache.InMemoryCacheStore;
import se.swedenconnect.oidf.base.client.AbstractFederationClient;
import se.swedenconnect.oidf.base.client.CacheMode;
import se.swedenconnect.oidf.base.client.CacheSettings;
import se.swedenconnect.oidf.base.client.FederationEndpoint;
import se.swedenconnect.oidf.base.client.SubordinateListingFilter;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * A caching federation client for the tests, whose HTTP layer is answered by a {@link TestFederation} and counts the
 * requests that reach it.
 *
 * @author Martin Lindström
 */
public class CachingTestClient extends AbstractFederationClient {

  private final TestFederation federation;

  private final List<URI> requests = new ArrayList<>();

  /**
   * Constructor. All endpoints use the cache.
   */
  public CachingTestClient(final TestFederation federation) {
    super(settings());
    this.federation = federation;
  }

  /**
   * Gives the requests that reached the HTTP layer.
   */
  public List<URI> requests() {
    return List.copyOf(this.requests);
  }

  @Override
  protected @NonNull HttpResult get(final @NonNull URI uri, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) {
    this.requests.add(uri);
    final EntityID entity = new EntityID("https://" + uri.getHost());
    final Map<String, String> query = parameters(uri.getRawQuery());
    try {
      return switch (uri.getPath()) {
        case "/.well-known/openid-federation" -> new HttpResult(200, "application/entity-statement+jwt",
            this.federation.entityConfiguration(entity, null).serialize());
        case "/fetch" -> new HttpResult(200, "application/entity-statement+jwt",
            this.federation.fetch(uri, new EntityID(query.get("sub"))).serialize());
        case "/list" -> new HttpResult(200, "application/json", JSONArray.toJSONString(
            this.federation.subordinateListing(uri, new SubordinateListingFilter(List.of(), null, null,
                    query.containsKey("intermediate") ? Boolean.valueOf(query.get("intermediate")) : null))
                .stream().map(EntityID::getValue).toList()));
        case "/resolve" -> new HttpResult(200, "application/resolve-response+jwt",
            this.federation.resolveResponse(uri, new EntityID(query.get("sub"))));
        default -> new HttpResult(404, null, null);
      };
    }
    catch (final FederationFetchException e) {
      return error(e);
    }
  }

  @Override
  protected @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
      final @NonNull Map<String, String> headers, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException {
    this.requests.add(uri);
    if (!"/status".equals(uri.getPath())) {
      return new HttpResult(404, null, null);
    }
    try {
      return new HttpResult(200, "application/trust-mark-status-response+jwt", this.federation
          .trustMarkStatus(uri, TrustMarkJwt.parse(parameters(encodedForm).get("trust_mark"))).serialize());
    }
    catch (final FederationFetchException e) {
      return error(e);
    }
    catch (final Exception e) {
      throw new IOException(e);
    }
  }

  private static HttpResult error(final FederationFetchException e) {
    final Integer status = e.getError().httpStatus();
    return new HttpResult(status != null ? status : 500, "application/json",
        "{\"error\":\"%s\"}".formatted(e.getError().errorCode() != null ? e.getError().errorCode() : "server_error"));
  }

  private static Map<String, String> parameters(final String encoded) {
    final Map<String, String> parameters = new HashMap<>();
    if (encoded != null) {
      for (final String pair : encoded.split("&")) {
        final int i = pair.indexOf('=');
        parameters.put(URLDecoder.decode(pair.substring(0, i), StandardCharsets.UTF_8),
            URLDecoder.decode(pair.substring(i + 1), StandardCharsets.UTF_8));
      }
    }
    return parameters;
  }

  private static CacheSettings settings() {
    final Map<FederationEndpoint, CacheMode> modes = new EnumMap<>(FederationEndpoint.class);
    for (final FederationEndpoint endpoint : FederationEndpoint.values()) {
      modes.put(endpoint, CacheMode.USE_CACHE);
    }
    return new CacheSettings(new InMemoryCacheStore(TestFederation.CLOCK), modes,
        CacheSettings.DEFAULT_TIME_TO_LIVE, CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE,
        CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE, CacheSettings.DEFAULT_REFRESH_FACTOR,
        CacheSettings.DEFAULT_REFRESH_PERIOD, CacheSettings.DEFAULT_RETRY_DELAY, TestFederation.CLOCK);
  }

}
