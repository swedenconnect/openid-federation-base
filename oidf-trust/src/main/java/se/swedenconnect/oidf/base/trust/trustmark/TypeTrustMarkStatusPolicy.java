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
package se.swedenconnect.oidf.base.trust.trustmark;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidf.base.model.TrustMarkJwt;

import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * A {@link TrustMarkStatusPolicy} configured per trust mark type: for each type, the longest acceptable age of a
 * status, or that the status is not checked. Other types are handled by another policy, by default
 * {@link TrustMarkStatusPolicy#defaultPolicy()}.
 *
 * @author Martin Lindström
 */
public final class TypeTrustMarkStatusPolicy implements TrustMarkStatusPolicy {

  /** The longest age per type. */
  private final Map<String, Duration> maxAges;

  /** The types whose status is not checked. */
  private final Set<String> notChecked;

  /** The policy for other types. */
  private final TrustMarkStatusPolicy otherTypes;

  /**
   * Constructor.
   *
   * @param maxAges the longest acceptable age of a status per trust mark type, {@link Duration#ZERO} to ask the
   *     issuer every time
   * @param notChecked the trust mark types whose status is not checked
   * @param otherTypes the policy for other types, or {@code null} for {@link TrustMarkStatusPolicy#defaultPolicy()}
   * @throws IllegalArgumentException if an age is negative, or a type is both checked and not checked
   */
  public TypeTrustMarkStatusPolicy(final @NonNull Map<String, Duration> maxAges,
      final @NonNull Set<String> notChecked, final @Nullable TrustMarkStatusPolicy otherTypes) {
    this.maxAges = Map.copyOf(Objects.requireNonNull(maxAges, "maxAges must not be null"));
    this.notChecked = Set.copyOf(Objects.requireNonNull(notChecked, "notChecked must not be null"));
    for (final Map.Entry<String, Duration> entry : this.maxAges.entrySet()) {
      if (entry.getValue().isNegative()) {
        throw new IllegalArgumentException("The age for %s must not be negative".formatted(entry.getKey()));
      }
      if (this.notChecked.contains(entry.getKey())) {
        throw new IllegalArgumentException("%s is both checked and not checked".formatted(entry.getKey()));
      }
    }
    this.otherTypes = otherTypes != null ? otherTypes : TrustMarkStatusPolicy.defaultPolicy();
  }

  /**
   * Creates a builder.
   *
   * @return the builder
   */
  public static @NonNull Builder builder() {
    return new Builder();
  }

  /** {@inheritDoc} */
  @Override
  public @Nullable Duration getMaxStatusAge(final @NonNull TrustMarkJwt trustMark) {
    final String type = trustMark.getTrustMarkType();
    if (this.notChecked.contains(type)) {
      return null;
    }
    final Duration maxAge = this.maxAges.get(type);
    return maxAge != null ? maxAge : this.otherTypes.getMaxStatusAge(trustMark);
  }

  /**
   * Builder for {@link TypeTrustMarkStatusPolicy}.
   */
  public static final class Builder {

    /** The longest age per type. */
    private final Map<String, Duration> maxAges = new HashMap<>();

    /** The types whose status is not checked. */
    private final Set<String> notChecked = new HashSet<>();

    /** The policy for other types, or {@code null} for the default. */
    private @Nullable TrustMarkStatusPolicy otherTypes;

    /**
     * Constructor.
     */
    private Builder() {
    }

    /**
     * Checks the status of a trust mark type.
     *
     * @param trustMarkType the trust mark type
     * @param maxAge the longest acceptable age of the status, {@link Duration#ZERO} to ask the issuer every time
     * @return this builder
     * @throws IllegalArgumentException if the age is negative
     */
    public @NonNull Builder check(final @NonNull String trustMarkType, final @NonNull Duration maxAge) {
      if (Objects.requireNonNull(maxAge, "maxAge must not be null").isNegative()) {
        throw new IllegalArgumentException("maxAge must not be negative");
      }
      this.notChecked.remove(Objects.requireNonNull(trustMarkType, "trustMarkType must not be null"));
      this.maxAges.put(trustMarkType, maxAge);
      return this;
    }

    /**
     * Does not check the status of a trust mark type.
     *
     * @param trustMarkType the trust mark type
     * @return this builder
     */
    public @NonNull Builder noCheck(final @NonNull String trustMarkType) {
      this.maxAges.remove(Objects.requireNonNull(trustMarkType, "trustMarkType must not be null"));
      this.notChecked.add(trustMarkType);
      return this;
    }

    /**
     * Sets the policy for the types that are not configured.
     *
     * @param otherTypes the policy
     * @return this builder
     */
    public @NonNull Builder otherTypes(final @NonNull TrustMarkStatusPolicy otherTypes) {
      this.otherTypes = Objects.requireNonNull(otherTypes, "otherTypes must not be null");
      return this;
    }

    /**
     * Builds the policy.
     *
     * @return the policy
     */
    public @NonNull TypeTrustMarkStatusPolicy build() {
      return new TypeTrustMarkStatusPolicy(this.maxAges, this.notChecked, this.otherTypes);
    }
  }

}
