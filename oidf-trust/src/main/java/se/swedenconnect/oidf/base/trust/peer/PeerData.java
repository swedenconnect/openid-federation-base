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
package se.swedenconnect.oidf.base.trust.peer;

/**
 * The application's own data about a peer, which its {@link PeerValidator} creates and the peer's
 * {@link PeerRecord} holds. The application implements this interface with a class of its own, for example the
 * settings it keeps for each OpenID Provider, and reads it back with {@link PeerRecord#getData(Class)}. When the
 * records are stored outside memory, a {@link PeerDataCodec} turns the data into text and back.
 *
 * @author Martin Lindström
 */
public interface PeerData {
}
