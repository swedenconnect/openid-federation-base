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
package se.swedenconnect.oidf.base.trust;

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.FetchError;
import se.swedenconnect.oidf.base.LibraryVersion;

import java.io.Serial;
import java.io.Serializable;
import java.util.List;
import java.util.Objects;

/**
 * A path that was given up while building trust chains. It is created by {@link TrustChainBuilder}.
 *
 * @author Martin Lindström
 */
public final class PathFailure implements Serializable {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /**
   * Why a path was given up.
   */
  public enum Reason {

    /** A statement could not be fetched. */
    FETCH_FAILED,

    /** A statement was not about the expected entity, or was not issued by it. */
    INVALID_STATEMENT,

    /** The path leads back to an entity already in it. */
    LOOP,

    /** The path has more Intermediates than the maximum path length of the build options. */
    MAX_PATH_LENGTH,

    /** The path breaks a {@code constraints} claim of a Subordinate Statement (OpenID Federation 1.0, Section 6.2). */
    CONSTRAINTS,

    /** The path goes through an excluded entity. */
    EXCLUDED,

    /** The path ends at an entity with no {@code authority_hints} that is not one of the Trust Anchors. */
    NO_TRUST_ANCHOR,

    /** A top-down search from a Trust Anchor did not find the subject. */
    NOT_FOUND,

    /** A chain was found, but is not valid according to the validator of the build options. */
    INVALID_CHAIN,

    /** A hint of the build options cannot be used, for example a known path that holds the subject. */
    INVALID_HINT
  }

  /** The entities of the path. */
  private final List<EntityID> path;

  /** The entity where the path broke. */
  private final EntityID entity;

  /** Why the path was given up. */
  private final Reason reason;

  /** A description. */
  private final String message;

  /** The fetch error, or {@code null}. */
  private final @Nullable FetchError fetchError;

  /**
   * Constructor.
   *
   * @param path the entities of the path
   * @param entity the entity where the path broke
   * @param reason why the path was given up
   * @param message a description
   * @param fetchError the fetch error, or {@code null}
   */
  PathFailure(final @NonNull List<EntityID> path, final @NonNull EntityID entity, final @NonNull Reason reason,
      final @NonNull String message, final @Nullable FetchError fetchError) {
    this.path = List.copyOf(Objects.requireNonNull(path, "path must not be null"));
    this.entity = Objects.requireNonNull(entity, "entity must not be null");
    this.reason = Objects.requireNonNull(reason, "reason must not be null");
    this.message = Objects.requireNonNull(message, "message must not be null");
    this.fetchError = fetchError;
  }

  /**
   * Gets the entities of the path, in the order they were visited: from the subject upward when building bottom-up,
   * and from the Trust Anchor downward when building top-down or following a known path.
   *
   * @return the entities of the path
   */
  public @NonNull List<EntityID> getPath() {
    return this.path;
  }

  /**
   * Gets the entity where the path broke.
   *
   * @return the entity identifier
   */
  public @NonNull EntityID getEntity() {
    return this.entity;
  }

  /**
   * Gets why the path was given up.
   *
   * @return the reason
   */
  public @NonNull Reason getReason() {
    return this.reason;
  }

  /**
   * Gets a description of the failure, for logging.
   *
   * @return the description
   */
  public @NonNull String getMessage() {
    return this.message;
  }

  /**
   * Gets the fetch error, for {@link Reason#FETCH_FAILED}.
   *
   * @return the fetch error, or {@code null} for other reasons
   */
  public @Nullable FetchError getFetchError() {
    return this.fetchError;
  }

  /**
   * Gives a description for logging.
   */
  @Override
  public @NonNull String toString() {
    return "%s at %s (path %s): %s".formatted(this.reason, this.entity, this.path, this.message);
  }

}
