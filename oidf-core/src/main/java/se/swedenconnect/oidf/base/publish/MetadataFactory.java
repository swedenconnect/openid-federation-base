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
package se.swedenconnect.oidf.base.publish;

import org.jspecify.annotations.NonNull;

import java.util.Map;

/**
 * Gives the metadata of one Entity Type of an entity, for its Entity Configuration. Protocol metadata, for example of
 * an OpenID Provider or a Relying Party, is often made by other components and depends on keys that are configured
 * elsewhere, so a factory gives it instead of fixed values.
 * <p>
 * The factory may be asked again, for example when the Entity Configuration is refreshed, so that changed metadata,
 * such as new keys after a key rollover, is published.
 * </p>
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface MetadataFactory {

  /**
   * Gives the metadata of the Entity Type, as it is to be published.
   *
   * @return the metadata
   */
  @NonNull Map<String, Object> getMetadata();

}
