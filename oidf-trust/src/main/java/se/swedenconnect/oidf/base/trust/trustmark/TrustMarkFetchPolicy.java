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

import com.nimbusds.openid.connect.sdk.federation.entities.EntityID;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Tells which trust marks are fetched from their issuers, at their trust mark endpoint (OpenID Federation 1.0,
 * Section 8.6), in addition to the trust marks that the subject presents in its Entity Configuration.
 * <p>
 * Each {@link Entry} names a trust mark type, optionally the issuer to ask, and what is done when the subject presents
 * a valid trust mark of the type. Without an issuer, the issuers that the subject's Trust Anchor lists for the type in
 * {@code trust_mark_issuers} are asked. An issuer named in an entry is accepted for the type without asking the
 * {@link TrustMarkIssuerPolicy}.
 * </p>
 * <p>
 * The issuers are asked when the subject presents no valid trust mark of the type. When the subject does present one,
 * it is kept, or renewed by asking the issuers for a newer one ({@link WhenPresented}). A renewal that fails keeps the
 * presented trust mark.
 * </p>
 *
 * @author Martin Lindström
 */
public final class TrustMarkFetchPolicy {

  /**
   * What is done when the subject presents a valid trust mark of a fetched type.
   */
  public enum WhenPresented {

    /** The presented trust mark is used, and the issuer is not asked. */
    KEEP,

    /** The issuer is asked for a newer trust mark; if that fails, the presented one is used. */
    RENEW
  }

  /** The entries by trust mark type. */
  private final Map<String, Entry> entries;

  /**
   * Constructor.
   *
   * @param entries the trust mark types to fetch
   * @throws IllegalArgumentException if a trust mark type appears twice
   */
  public TrustMarkFetchPolicy(final @NonNull Collection<Entry> entries) {
    final Map<String, Entry> byType = new LinkedHashMap<>();
    for (final Entry entry : Objects.requireNonNull(entries, "entries must not be null")) {
      if (byType.put(Objects.requireNonNull(entry, "entries must not hold null").getTrustMarkType(), entry) != null) {
        throw new IllegalArgumentException("The trust mark type %s appears twice".formatted(entry.getTrustMarkType()));
      }
    }
    this.entries = Map.copyOf(byType);
  }

  /**
   * Gives the policy that fetches no trust marks; only those the subject presents are used.
   *
   * @return the policy
   */
  public static @NonNull TrustMarkFetchPolicy none() {
    return new TrustMarkFetchPolicy(List.of());
  }

  /**
   * Gets the trust mark types that are fetched from their issuers.
   *
   * @return the trust mark types
   */
  public @NonNull Set<String> getTypes() {
    return this.entries.keySet();
  }

  /**
   * Gets the entry for a trust mark type.
   *
   * @param trustMarkType the trust mark type
   * @return the entry, or {@code null} if the type is not fetched
   */
  public @Nullable Entry getEntry(final @NonNull String trustMarkType) {
    return this.entries.get(trustMarkType);
  }

  /**
   * A trust mark type that is fetched from its issuers.
   */
  @SuppressWarnings("ClassCanBeRecord")
  public static final class Entry {

    /** The trust mark type. */
    private final String trustMarkType;

    /** The issuer to ask, or {@code null} for those listed by the Trust Anchor. */
    private final @Nullable EntityID issuer;

    /** What is done when the subject presents a valid trust mark of the type. */
    private final WhenPresented whenPresented;

    /**
     * Constructor.
     *
     * @param trustMarkType the trust mark type
     * @param issuer the issuer to ask, or {@code null} for the issuers that the subject's Trust Anchor lists for the
     *     type in {@code trust_mark_issuers}
     * @param whenPresented what is done when the subject presents a valid trust mark of the type, or {@code null} for
     *     {@link WhenPresented#KEEP}
     */
    public Entry(final @NonNull String trustMarkType, final @Nullable EntityID issuer,
        final @Nullable WhenPresented whenPresented) {
      this.trustMarkType = Objects.requireNonNull(trustMarkType, "trustMarkType must not be null");
      this.issuer = issuer;
      this.whenPresented = whenPresented != null ? whenPresented : WhenPresented.KEEP;
    }

    /**
     * Gets the trust mark type.
     *
     * @return the trust mark type
     */
    public @NonNull String getTrustMarkType() {
      return this.trustMarkType;
    }

    /**
     * Gets the issuer to ask.
     *
     * @return the issuer, or {@code null} for those listed by the subject's Trust Anchor
     */
    public @Nullable EntityID getIssuer() {
      return this.issuer;
    }

    /**
     * Gets what is done when the subject presents a valid trust mark of the type.
     *
     * @return what is done
     */
    public @NonNull WhenPresented getWhenPresented() {
      return this.whenPresented;
    }
  }

}
