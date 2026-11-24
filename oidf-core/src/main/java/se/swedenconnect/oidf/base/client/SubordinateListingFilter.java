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
package se.swedenconnect.oidf.base.client;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Objects;

/**
 * The filter parameters of a subordinate listing request (OpenID Federation 1.0, Section 8.2.1). A parameter that is
 * not set is not sent.
 *
 * @param entityTypes the Entity Types to list ({@code entity_type}), empty for all
 * @param trustMarked whether to list only entities with a valid trust mark ({@code trust_marked}), or {@code null}
 * @param trustMarkType the trust mark type that listed entities must have ({@code trust_mark_type}), or
 *     {@code null}
 * @param intermediate whether to list only intermediates, or only entities that are not intermediates
 *     ({@code intermediate}), or {@code null}
 * @author Martin Lindström
 */
public record SubordinateListingFilter(@NonNull List<EntityType> entityTypes, @Nullable Boolean trustMarked,
    @Nullable String trustMarkType, @Nullable Boolean intermediate) {

  /** A filter with no parameters, which lists all immediate subordinates. */
  public static final SubordinateListingFilter NONE = new SubordinateListingFilter(List.of(), null, null, null);

  /**
   * Constructor.
   *
   * @param entityTypes the Entity Types to list, empty for all
   * @param trustMarked whether to list only entities with a valid trust mark, or {@code null}
   * @param trustMarkType the trust mark type that listed entities must have, or {@code null}
   * @param intermediate whether to list only intermediates, or only entities that are not intermediates, or
   *     {@code null}
   */
  public SubordinateListingFilter {
    entityTypes = List.copyOf(Objects.requireNonNull(entityTypes, "entityTypes must not be null"));
  }

  /**
   * Creates a filter that lists the subordinates of the given Entity Types.
   *
   * @param entityTypes the Entity Types to list
   * @return the filter
   */
  public static @NonNull SubordinateListingFilter of(final @NonNull EntityType... entityTypes) {
    return new SubordinateListingFilter(List.of(entityTypes), null, null, null);
  }

}
