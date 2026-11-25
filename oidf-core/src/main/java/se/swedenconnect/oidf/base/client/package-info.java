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
/**
 * The federation client: the {@link se.swedenconnect.oidf.base.client.FederationClient} interface for the endpoints of
 * OpenID Federation 1.0, the {@link se.swedenconnect.oidf.base.client.AbstractFederationClient} base class with the
 * logic shared by all implementations, and implementations on {@code java.net.http} and Apache HttpClient. The
 * {@link se.swedenconnect.oidf.base.client.TrustMarkFetcher} fetches and checks trust marks.
 */
package se.swedenconnect.oidf.base.client;
