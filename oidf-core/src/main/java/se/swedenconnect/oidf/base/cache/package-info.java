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
 * Caching of fetched federation data: the statements and listings as they were fetched, each under the URL of its
 * request. Results such as resolved entities are not cached here.
 * <p>
 * The package holds the {@link se.swedenconnect.oidf.base.cache.CacheStore} interface, an in-memory store and
 * {@link se.swedenconnect.oidf.base.cache.FederationFetchCache}, which parses cached values into the statement types.
 * </p>
 */
package se.swedenconnect.oidf.base.cache;
