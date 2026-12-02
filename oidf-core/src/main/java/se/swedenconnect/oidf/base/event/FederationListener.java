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
package se.swedenconnect.oidf.base.event;

/**
 * The common interface of the listener interfaces of the federation libraries, one per area, for example the
 * listener of the federation client. A listener implements one or more of them, and is registered on
 * {@link FederationListeners}. The methods of a listener interface have default implementations that do nothing, so a
 * listener only implements the events it wants.
 * <p>
 * Listeners are called synchronously, in the thread that caused the event. A listener must therefore be fast, and hand
 * slow work, such as writing to a remote audit log, to an executor of its own.
 * </p>
 *
 * @author Martin Lindström
 */
public interface FederationListener {
}
