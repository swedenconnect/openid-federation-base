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
 * Resolving entities: locally with {@link se.swedenconnect.oidf.base.trust.resolution.EntityResolver}, including the
 * metadata of a trust chain's subject (OpenID Federation 1.0, Sections 6.1 and 6.2), or through a federation resolver
 * (Section 8.3) with {@link se.swedenconnect.oidf.base.trust.resolution.FederationResolverClient} and the
 * {@link se.swedenconnect.oidf.base.trust.resolution.ResolverTrustManager} that knows the keys of the resolvers.
 */
package se.swedenconnect.oidf.base.trust.resolution;
