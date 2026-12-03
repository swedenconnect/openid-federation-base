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
 * The Federation Entity Keys of an entity: the {@link se.swedenconnect.oidf.base.keys.FederationEntityKeys} interface,
 * which gives the keys to publish, the historical keys and signing, and an implementation on credentials-support. It
 * also covers the keys of the other Entity Types of an entity, published as {@code jwks}, {@code jwks_uri} or
 * {@code signed_jwks_uri}, which {@link se.swedenconnect.oidf.base.keys.JwksResolver} gets.
 */
package se.swedenconnect.oidf.base.keys;
