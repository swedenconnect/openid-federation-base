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
 * Claims sets and models for the JWTs of OpenID Federation 1.0, following the final specification.
 * <p>
 * The corresponding classes of the Nimbus SDK follow an earlier draft. Where a Nimbus class can be extended, the class
 * here extends it, deprecates the methods for claims that have been renamed, and lets them read and write the claims
 * of the final specification. Where the Nimbus class is final, this package has its own class, and its Javadoc tells
 * why the Nimbus class cannot be used. These classes are expected to be deprecated when the Nimbus SDK supports the
 * final specification.
 * </p>
 */
package se.swedenconnect.oidf.base.nimbus.federation;
