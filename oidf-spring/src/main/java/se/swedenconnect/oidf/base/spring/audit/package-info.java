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
 * Audit events from the federation events, for spring-audit-support. Each transformer turns federation events that
 * reach Spring as {@link se.swedenconnect.oidf.base.spring.event.FederationApplicationEvent}s into audit events.
 * spring-audit-support is an optional dependency, needed only when these classes are used.
 */
package se.swedenconnect.oidf.base.spring.audit;
