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
package se.swedenconnect.oidf.base.trust.registry;

import org.jspecify.annotations.NonNull;

import java.text.ParseException;

/**
 * Turns the application's data of a peer into text and back, for stores that save their records outside the memory,
 * such as a file or Redis. A store that keeps records in memory only needs no codec.
 *
 * @param <D> the type of the application's data
 * @author Martin Lindström
 */
public interface PeerDataCodec<D> {

  /**
   * Turns data into text.
   *
   * @param data the data
   * @return the text
   */
  @NonNull String encode(final @NonNull D data);

  /**
   * Turns text made by {@link #encode(Object)} back into data.
   *
   * @param text the text
   * @return the data
   * @throws ParseException if the text cannot be read
   */
  @NonNull D decode(final @NonNull String text) throws ParseException;

}
