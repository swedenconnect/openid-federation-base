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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.client.auth.ClientAuthenticationCallback;
import se.swedenconnect.oidf.base.event.FederationListeners;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A federation client for tests, which gives prepared responses and records the requests.
 *
 * @author Martin Lindström
 */
class StubFederationClient extends AbstractFederationClient {

  private final Map<URI, Object> responses = new ConcurrentHashMap<>();

  private final Map<URI, AtomicInteger> calls = new ConcurrentHashMap<>();

  private final List<URI> requests = new CopyOnWriteArrayList<>();

  private final Map<URI, String> forms = new ConcurrentHashMap<>();

  private final Map<URI, Map<String, String>> headers = new ConcurrentHashMap<>();

  private CountDownLatch started;

  private CountDownLatch release;

  StubFederationClient(final CacheSettings cacheSettings) {
    super(cacheSettings);
  }

  StubFederationClient(final CacheSettings cacheSettings, final FederationListeners listeners) {
    super(cacheSettings, listeners);
  }

  StubFederationClient(final CacheSettings cacheSettings, final ClientAuthenticationCallback authentication) {
    super(cacheSettings, null, authentication);
  }

  String form(final URI uri) {
    return this.forms.get(uri);
  }

  Map<String, String> headers(final URI uri) {
    return this.headers.get(uri);
  }

  void respond(final URI uri, final int status, final String body) {
    this.responses.put(uri, new HttpResult(status, "application/json", body));
  }

  /**
   * Responds with a body, as JSON if it starts with {@code [} and as an Entity Statement otherwise.
   */
  void respond(final URI uri, final String body) {
    this.respond(uri, body.startsWith("[") ? "application/json" : "application/entity-statement+jwt", body);
  }

  void respond(final URI uri, final String contentType, final String body) {
    this.responses.put(uri, new HttpResult(200, contentType, body));
  }

  void respond(final URI uri, final IOException e) {
    this.responses.put(uri, e);
  }

  /**
   * Makes each request wait for {@code release}, after counting down {@code started}.
   */
  void blockOn(final CountDownLatch started, final CountDownLatch release) {
    this.started = started;
    this.release = release;
  }

  int calls(final URI uri) {
    final AtomicInteger count = this.calls.get(uri);
    return count != null ? count.get() : 0;
  }

  /**
   * Gives the URLs that were called, in order.
   */
  List<URI> requests() {
    return List.copyOf(this.requests);
  }

  @Override
  protected @NonNull HttpResult get(final @NonNull URI uri, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException {
    return this.response(uri);
  }

  @Override
  protected @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
      final @NonNull Map<String, String> headers, final @NonNull FederationEndpoint endpoint,
      final @Nullable EntityID entityId) throws IOException {
    this.forms.put(uri, encodedForm);
    this.headers.put(uri, headers);
    return this.response(uri);
  }

  private HttpResult response(final URI uri) throws IOException {
    this.requests.add(uri);
    this.calls.computeIfAbsent(uri, u -> new AtomicInteger()).incrementAndGet();
    if (this.started != null) {
      this.started.countDown();
      try {
        if (!this.release.await(5, TimeUnit.SECONDS)) {
          throw new IOException("Not released");
        }
      }
      catch (final InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IOException("Interrupted", e);
      }
    }
    final Object response = this.responses.get(uri);
    if (response instanceof final IOException e) {
      throw e;
    }
    return response instanceof final HttpResult result ? result : new HttpResult(404, null, null);
  }

}
